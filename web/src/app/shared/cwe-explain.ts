/**
 * Plain-language explanations of the most common weakness types: what goes wrong, and the usual remedy. Written for IT and security staff
 * who are not developers; deliberately short. The id keys are the same as shared/cwe-names.ts. Strings go through tr() so they can be translated.
 */
import { tr } from '../i18n/tr';

interface Explain {
  what: string;
  fix: string;
}

const T: Record<string, () => Explain> = {
  'CWE-20': () => ({ what: tr('The program accepts input without checking that it is what it expects (type, length, range, format), so unexpected input reaches code that cannot handle it.'), fix: tr('Check every input on the server side against an allow-list of valid values, and reject the rest.') }),
  'CWE-22': () => ({ what: tr('A file name or path from the user is used to open a file without limiting where it may point, so "../" sequences reach files outside the intended folder.'), fix: tr('Resolve the final path and refuse anything outside the allowed folder; do not build paths from user input.') }),
  'CWE-77': () => ({ what: tr('User-controlled text is put into a command that another component runs, so an attacker can add commands of their own.'), fix: tr('Avoid building commands from text; call the function directly or pass arguments as separate values.') }),
  'CWE-78': () => ({ what: tr('User-controlled text ends up in an operating system command line, so an attacker can run other commands on the server.'), fix: tr('Do not call a shell with user input; use library functions or pass arguments as a list, and validate against an allow-list.') }),
  'CWE-79': () => ({ what: tr('User-supplied text is shown on a web page without being made safe, so an attacker can run script in other visitors\' browsers.'), fix: tr('Encode output for the place it is shown and use a content security policy; frameworks that escape by default help.') }),
  'CWE-89': () => ({ what: tr('User input is placed into a database query as text, so an attacker can change the query and read or alter data.'), fix: tr('Use parameterized queries (prepared statements) and least-privilege database accounts.') }),
  'CWE-94': () => ({ what: tr('The program builds code from outside input and runs it, so an attacker can make it run their code.'), fix: tr('Do not evaluate input as code; use data formats and fixed logic instead.') }),
  'CWE-116': () => ({ what: tr('Output is not encoded correctly for where it is going (a page, a command, a file), so special characters change its meaning.'), fix: tr('Encode or escape output for its destination, using the framework\'s own functions.') }),
  'CWE-119': () => ({ what: tr('The program reads or writes memory outside the buffer it should be using, which can crash it or let an attacker run code.'), fix: tr('Apply the vendor update; for developers, use bounds-checked functions or a memory-safe language.') }),
  'CWE-120': () => ({ what: tr('Data is copied into a buffer without checking that it fits, overwriting the memory next to it.'), fix: tr('Apply the vendor update; check sizes before copying.') }),
  'CWE-125': () => ({ what: tr('The program reads memory past the end of a buffer, which can leak data or crash the program.'), fix: tr('Apply the vendor update; validate lengths and indexes before reading.') }),
  'CWE-190': () => ({ what: tr('A calculation produces a number too large for its type and wraps around, leading to wrong sizes and memory errors.'), fix: tr('Check ranges before arithmetic and use wider or checked integer types.') }),
  'CWE-200': () => ({ what: tr('Information is shown to someone who should not see it, for example in an error message, a log or a response.'), fix: tr('Return only what the caller needs, keep details out of error messages, and restrict access to logs.') }),
  'CWE-269': () => ({ what: tr('Privileges are assigned, kept or checked wrongly, so a user or process can do more than it should.'), fix: tr('Give accounts and services the least privilege they need and review how privileges change.') }),
  'CWE-276': () => ({ what: tr('Files, folders or settings are created with permissions that are too open by default.'), fix: tr('Set restrictive defaults and review permissions after installation.') }),
  'CWE-284': () => ({ what: tr('Access to a resource is not properly restricted, so people can use things they should not.'), fix: tr('Enforce access checks on the server for every request, with deny by default.') }),
  'CWE-287': () => ({ what: tr('The system does not properly prove who a user or caller is, so someone can pretend to be another user.'), fix: tr('Use a well-tested authentication mechanism, require multi-factor authentication where possible, and apply updates.') }),
  'CWE-295': () => ({ what: tr('A certificate is not checked correctly, so a connection can be intercepted by someone posing as the server.'), fix: tr('Verify certificate chains and host names, and never disable the checks.') }),
  'CWE-306': () => ({ what: tr('An important function can be used without logging in at all.'), fix: tr('Require authentication for every sensitive function, and do not expose management interfaces to the internet.') }),
  'CWE-312': () => ({ what: tr('Sensitive data such as passwords or keys is stored as readable text.'), fix: tr('Encrypt sensitive data at rest, hash passwords, and keep keys in a proper secrets store.') }),
  'CWE-319': () => ({ what: tr('Sensitive data travels over the network without encryption, so others on the path can read it.'), fix: tr('Use TLS for all connections that carry sensitive data.') }),
  'CWE-326': () => ({ what: tr('The encryption used is too weak to protect the data for long.'), fix: tr('Use current, recommended algorithms and key lengths.') }),
  'CWE-327': () => ({ what: tr('A broken or outdated cryptographic algorithm is used, so protected data can be recovered or forged.'), fix: tr('Replace it with a modern standard algorithm and library.') }),
  'CWE-345': () => ({ what: tr('The program does not properly check that data really comes from who it claims, or that it was not changed on the way.'), fix: tr('Verify signatures or message codes before trusting data, including updates.') }),
  'CWE-352': () => ({ what: tr('A website accepts a request without checking that the user meant to send it, so another site can make the user\'s browser perform actions.'), fix: tr('Use anti-forgery tokens and same-site cookies.') }),
  'CWE-362': () => ({ what: tr('Two operations running at the same time interfere with each other, and the result depends on timing.'), fix: tr('Apply the vendor update; for developers, synchronise access to shared resources.') }),
  'CWE-400': () => ({ what: tr('A request can make the system use up memory, processor time or connections without limit, causing a denial of service.'), fix: tr('Set limits and timeouts, and apply the vendor update.') }),
  'CWE-401': () => ({ what: tr('Memory is not released when it is no longer needed, so the program slowly uses up memory.'), fix: tr('Apply the vendor update; restart services as a stopgap.') }),
  'CWE-415': () => ({ what: tr('The same memory is freed twice, which can corrupt the program\'s memory and sometimes allow code execution.'), fix: tr('Apply the vendor update.') }),
  'CWE-416': () => ({ what: tr('The program keeps using memory after it has been freed, which can crash it or let an attacker run code.'), fix: tr('Apply the vendor update; this is a common browser and system flaw, so update promptly.') }),
  'CWE-426': () => ({ what: tr('The program looks for a file or library in a folder an attacker can write to, and runs the attacker\'s copy.'), fix: tr('Use full paths for what you run, and restrict who can write to search folders.') }),
  'CWE-434': () => ({ what: tr('A website lets users upload files of dangerous kinds, which can then be run on the server.'), fix: tr('Allow only needed file types, rename and store uploads outside the web root, and never run them.') }),
  'CWE-476': () => ({ what: tr('The program uses a pointer that points to nothing, which usually crashes it.'), fix: tr('Apply the vendor update; check for empty values before use.') }),
  'CWE-502': () => ({ what: tr('Data from outside is turned back into program objects without checks, so an attacker can make the program run code or take unintended actions.'), fix: tr('Do not deserialize untrusted data; use plain data formats and apply the vendor update.') }),
  'CWE-532': () => ({ what: tr('Secrets or personal data are written to log files.'), fix: tr('Keep sensitive values out of logs and restrict who can read them.') }),
  'CWE-601': () => ({ what: tr('A site redirects visitors to an address taken from the request, so a link on a trusted site can send people to a malicious one.'), fix: tr('Redirect only to an allow-list of known addresses.') }),
  'CWE-611': () => ({ what: tr('An XML parser follows references to external files or addresses inside the document, so an attacker can read files or reach internal systems.'), fix: tr('Disable external entities and DTD processing in the XML parser.') }),
  'CWE-639': () => ({ what: tr('A request names an object by an id the user controls, and the program does not check that the user may access it.'), fix: tr('Check ownership or permission for every object the request names.') }),
  'CWE-668': () => ({ what: tr('A resource is exposed to people or systems it was not meant for.'), fix: tr('Limit what is reachable from outside and review network exposure.') }),
  'CWE-732': () => ({ what: tr('A security-critical resource is given permissions that let the wrong people read or change it.'), fix: tr('Tighten permissions to what is needed.') }),
  'CWE-754': () => ({ what: tr('The program does not handle unusual or error conditions properly, so unexpected situations cause failures.'), fix: tr('Apply the vendor update; for developers, check results and handle every failure path.') }),
  'CWE-770': () => ({ what: tr('The program allocates resources for requests without any limit, so many requests exhaust the system.'), fix: tr('Set quotas, rate limits and maximum sizes.') }),
  'CWE-787': () => ({ what: tr('The program writes memory outside the buffer it should be using, which can corrupt data or let an attacker run code.'), fix: tr('Apply the vendor update; this is among the most serious and most common memory flaws, so do not delay.') }),
  'CWE-798': () => ({ what: tr('A password or key is built into the product, so everyone who has the product, or its documentation, has the same access.'), fix: tr('Apply the vendor update and change any default credentials; products should not ship fixed passwords.') }),
  'CWE-862': () => ({ what: tr('The program does not check whether a user is allowed to do an action at all.'), fix: tr('Add a server-side authorization check to every action, with deny by default.') }),
  'CWE-863': () => ({ what: tr('The program checks permission, but wrongly, so some users can do things they should not.'), fix: tr('Review and test the authorization rules; apply the vendor update.') }),
  'CWE-918': () => ({ what: tr('The server fetches an address given by the user, so an attacker can make it contact internal systems or services that are not reachable from outside.'), fix: tr('Allow only known destinations, block internal address ranges, and do not return raw responses.') }),
  'CWE-1321': () => ({ what: tr('An attacker can change the shared prototype of objects in JavaScript, altering how the whole application behaves.'), fix: tr('Apply the library update; avoid merging untrusted objects into existing ones.') }),
  'CWE-1333': () => ({ what: tr('A text pattern (regular expression) takes enormous time on crafted input, freezing the program.'), fix: tr('Apply the library update; limit input length and use safe pattern engines.') }),
};

export function cweExplain(id: string): { what: string; fix: string } | null {
  const e = T[id];
  return e ? e() : null;
}

export const CWE_EXPLAIN_IDS = Object.keys(T);
