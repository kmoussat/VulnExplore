import { DatasetCache } from './dataset';
import { NOTICE, TOOLS, ToolInputError } from './tools';

export const SERVER_VERSION = '0.1.0';
const SUPPORTED = ['2025-06-18', '2025-03-26', '2024-11-05'];
const MAX_RESPONSE_CHARS = 200_000;

export const INSTRUCTIONS =
  'Read-only access to the VulnExplore data set: the CISA Known Exploited Vulnerabilities catalog joined with EPSS and NVD data. ' +
  'Use data_status first to see how fresh it is. Only catalog entries are covered, so "not found" is not "safe". ' + NOTICE;

type Id = string | number | null;
interface Request {
  jsonrpc?: string;
  id?: Id;
  method?: string;
  params?: Record<string, unknown>;
}

const err = (id: Id, code: number, message: string) => ({ jsonrpc: '2.0', id, error: { code, message } });
const ok = (id: Id, result: unknown) => ({ jsonrpc: '2.0', id, result });

/** Handles one JSON-RPC message. Returns the response, or null for notifications (which must not be answered). */
export async function handleMessage(msg: unknown, data: DatasetCache): Promise<unknown | null> {
  if (!msg || typeof msg !== 'object' || Array.isArray(msg)) return err(null, -32600, 'Invalid request');
  const req = msg as Request;
  const isNotification = req.id === undefined;
  const id: Id = req.id === undefined ? null : req.id;
  if (req.jsonrpc !== '2.0' || typeof req.method !== 'string') return isNotification ? null : err(id, -32600, 'Invalid request');
  if (isNotification) return null; // notifications/initialized, notifications/cancelled, ...
  if (typeof id !== 'string' && typeof id !== 'number') return err(null, -32600, 'Invalid request id');

  switch (req.method) {
    case 'initialize': {
      const asked = typeof req.params?.['protocolVersion'] === 'string' ? (req.params['protocolVersion'] as string) : '';
      return ok(id, {
        protocolVersion: SUPPORTED.includes(asked) ? asked : SUPPORTED[0],
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'vulnexplore', title: 'VulnExplore', version: SERVER_VERSION },
        instructions: INSTRUCTIONS,
      });
    }
    case 'ping':
      return ok(id, {});
    case 'tools/list':
      return ok(id, { tools: TOOLS.map(({ name, title, description, inputSchema, annotations }) => ({ name, title, description, inputSchema, annotations })) });
    case 'tools/call': {
      const name = req.params?.['name'];
      const tool = TOOLS.find((t) => t.name === name);
      if (!tool) return err(id, -32602, `Unknown tool: ${String(name).slice(0, 60)}`);
      const args = req.params?.['arguments'];
      if (args !== undefined && (args === null || typeof args !== 'object' || Array.isArray(args))) return err(id, -32602, 'arguments must be an object');
      try {
        const ds = await data.get();
        const out = tool.run((args as Record<string, unknown>) ?? {}, ds);
        let text = JSON.stringify(out, null, 2);
        if (text.length > MAX_RESPONSE_CHARS) text = JSON.stringify({ error: 'result too large; narrow the query or lower the limit' });
        return ok(id, { content: [{ type: 'text', text }], structuredContent: text.length <= MAX_RESPONSE_CHARS ? out : undefined, isError: false });
      } catch (e) {
        const message = e instanceof ToolInputError ? e.message : `The data could not be loaded: ${(e as Error).message}`;
        return ok(id, { content: [{ type: 'text', text: message }], isError: true });
      }
    }
    default:
      return err(id, -32601, `Method not found: ${req.method.slice(0, 60)}`);
  }
}

/** Parses one stdio line and answers it. Never throws. */
export async function handleLine(line: string, data: DatasetCache): Promise<string | null> {
  let msg: unknown;
  try {
    msg = JSON.parse(line);
  } catch {
    return JSON.stringify(err(null, -32700, 'Parse error'));
  }
  const batch = Array.isArray(msg) ? msg : null;
  if (batch) {
    if (batch.length === 0) return JSON.stringify(err(null, -32600, 'Invalid request'));
    const responses = (await Promise.all(batch.map((m) => handleMessage(m, data)))).filter((r) => r !== null);
    return responses.length ? JSON.stringify(responses) : null;
  }
  const res = await handleMessage(msg, data);
  return res === null ? null : JSON.stringify(res);
}
