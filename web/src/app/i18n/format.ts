/** Fills {0}, {1}... into a message. Values are inserted as text; nothing here can produce markup. */
export function format(message: string, params?: readonly unknown[]): string {
  if (!params?.length) return message;
  return message.replace(/\{(\d+)\}/g, (_, i: string) => String(params[Number(i)] ?? ''));
}
