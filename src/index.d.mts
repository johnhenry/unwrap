/** What a value was recognised as. Your own formats use `custom`. New releases may add kinds. */
export type Kind =
  | 'auth' | 'base64' | 'binary' | 'cbor' | 'cert' | 'color' | 'cookie' | 'cron' | 'curl' | 'custom'
  | 'datauri' | 'date' | 'deflate' | 'der' | 'entities' | 'escaped' | 'gzip' | 'hex' | 'html' | 'http' | 'image' | 'ip'
  | 'json' | 'jsonl' | 'jsonstring' | 'jwe' | 'jwt' | 'list' | 'msgpack' | 'number' | 'otpauth' | 'paseto' | 'pem'
  | 'percent' | 'protobuf' | 'pubkey' | 'query' | 'saml' | 'secret' | 'snowflake' | 'sshkey' | 'stacktrace' | 'svg'
  | 'text' | 'timestamp' | 'traceparent' | 'ulid' | 'url' | 'uuid' | 'xml' | 'xray' | 'zip' | 'zlib'
  | (string & {});

export interface Field {
  /** Name, such as `Issuer`. */
  k: string;
  /** Value, always text. */
  v: string;
  tone?: 'good' | 'warn' | 'bad';
}

/** One layer of a value. Layers point back at their parent, so use `toPlain` from `@johnhenry/unwrap/render` to make JSON of a tree. */
export interface Layer {
  kind: Kind;
  /** Name for people, such as `JSON Web Token`. */
  label: string;
  /** 0 to 1. Only useful for comparing readings of the same value. */
  confidence: number;
  summary: string;
  fields: Field[];
  /** Plain sentences, such as `Expired 3 days ago.` */
  warnings: string[];
  /** The layers and values found inside. */
  children: Layer[];
  /** Other ways to read the value. Pass a `kind` as `analyze(value, { as: kind })`. */
  alts?: { kind: Kind; label: string }[];
  /** The text of this layer, without the white space around it. Absent on binary layers. */
  input?: string;
  /** The content of a binary layer. */
  bytes?: Uint8Array;
  /** The decoded value, for layers that hold data. */
  json?: unknown;
  /** The same as formatted text, with long numbers intact. */
  jsonText?: string;
  text?: string;
  /** A hex dump of the start of unidentified bytes. */
  hex?: string;
  image?: { mime: string; bytes: Uint8Array };
  /** Where this was found in its parent, such as `decoded`, `?state` or `$.user.token`. */
  via?: string;
  parent?: Layer;
  /** More was inside than `maxNodes` or the depth limit allows. */
  truncated?: boolean;
}

export interface AnalyzeOptions {
  /** The time that "expired" and "2 hours ago" are measured from, in milliseconds. Default: now. */
  now?: number;
  /** How many values to open. Default: 120. */
  maxNodes?: number;
  /** Read the outside as this kind if it fits. `list`: several values. `whole`: one value, never split. Ignored for bytes. */
  as?: Kind | 'list' | 'whole';
}

/** Name a value and open every layer inside it. Returns null for empty text. */
export function analyze(input: string | Uint8Array, options?: AnalyzeOptions): Promise<Layer | null>;

/** Signs a token again: gets the text to sign and the algorithm, returns the signature as base64url. */
export type Sign = (signingInput: string, alg: string) => Promise<string> | string;

export interface Editable {
  format: 'json' | 'text';
  /** The text to edit and hand to `rewrap`. */
  text: string;
  /** A change here removes the signature of a token, unless you sign it again. */
  signed: boolean;
}

/** The text to edit in this layer, or null when it, or a layer around it, is read-only. */
export function editable(node: Layer): Editable | null;

export interface Rewrapped {
  /** The whole outer value, rebuilt. Bytes only when the outside is binary. */
  value: string | Uint8Array;
  /** What changed besides the edit, such as a removed signature. */
  notes: string[];
}

/** Replace the text of one layer and rebuild every layer around it. Throws when the layer is read-only. */
export function rewrap(node: Layer, text: string, options?: { sign?: Sign }): Promise<Rewrapped>;

/** Change one value by its path, wherever it is buried. Text stays text; elsewhere `value` is read as JSON if it can be. Throws when the path matches nothing, or several layers. */
export function setValue(
  tree: Layer,
  /** `$.user.name`, `$.items[0]`, `$["odd key"]`, or `?name` for a URL parameter. */
  path: string,
  value: string,
  options?: { /** The kind of layer to change, when the path is in several. */ in?: Kind; sign?: Sign },
): Promise<Rewrapped & { /** Label of the layer that was changed. */ layer: string }>;

export interface Difference {
  label: string;
  via?: string;
  status: 'same' | 'changed' | 'added' | 'removed';
  /** A side is undefined when it is missing there. */
  changes: { name: string; a?: string; b?: string }[];
  children: Difference[];
  /** Changes here and below. 0 means the two are the same. */
  count: number;
  summary?: string;
}

/** Compare two trees layer by layer. */
export function compareTrees(a: Layer, b: Layer): Difference;

/** Compare two JSON values. `a` and `b` in the result are JSON text. */
export function diffJson(a: unknown, b: unknown): { path: string; a?: string; b?: string }[];

/** Check the signature of a JWT. `key`: a PEM public key or certificate, a JWK, a JWKS, or the shared secret. Does not check dates. */
export function verifyJwt(token: string, key: string): Promise<{ ok: boolean; detail: string }>;

/** Make a `sign` function from a PKCS#8 private key, a private JWK or a shared secret. */
export function signer(key: string): Sign;

export interface ChainResult {
  ok: boolean;
  /** `ok` is null for a remark that is neither a pass nor a failure. */
  steps: { ok: boolean | null; detail: string }[];
}

/** Check a PEM bundle, leaf first: signatures, dates and host name. Not whether the root is trusted. */
export function verifyChain(pem: string, options?: { host?: string; now?: number }): Promise<ChainResult>;

/** Compare data with a SHA-1, SHA-256, SHA-384 or SHA-512 hash in hex, base64, `sha256:…` or `sha256-…` form. */
export function verifyHash(data: string | Uint8Array, expected: string): Promise<{ ok: boolean; alg: string; actual: string; detail: string }>;

export interface RedactOptions {
  /** Also mask email, IPv4 and card numbers. */
  personal?: boolean;
  /** Also mask long random-looking values that could not be identified. */
  strict?: boolean;
}

export interface Redacted<T extends string | Uint8Array = string | Uint8Array> {
  /** The input with its secrets masked. The same type as the input. */
  value: T;
  found: {
    /** What the secret was replaced with, such as `REDACTED-PASSWORD-1`. */
    name: string;
    what: string;
    count: number;
    where: string;
    paths: string[];
    /** Offsets in the input text. Empty for bytes. */
    positions: number[];
  }[];
  /** Values that look random, could not be identified, and were left in place. */
  unchecked: { why: string; length: number; /** The first characters. */ start: string; count: number; where: string; position: number }[];
  notes: string[];
}

/** Mask secrets in every layer. Cannot recognise every secret. Throws when bytes hold a secret and cannot be rebuilt. */
export function redact<T extends string | Uint8Array>(input: T, options?: RedactOptions): Promise<Redacted<T extends string ? string : Uint8Array>>;

/** Whether a name such as `apiKey` or `db_password` announces a secret. */
export function isSensitive(name: string): boolean;

export interface Spotted {
  /** Line numbers, or request numbers in a HAR file. */
  at: number[];
  count: number;
}

export interface ScanResult {
  kind: 'text' | 'har';
  /** How many lines or requests. */
  size: number;
  unit: 'line' | 'request';
  requests?: { n: number; method: string; status: number; where: string; at?: string }[];
  /** What to act on: exposed secrets, and problems such as an expired token. */
  attention: (Spotted & { level: 'secret' | 'problem'; what: string; detail: string; name?: string })[];
  tokens: (Spotted & { kind: Kind; label: string; summary: string; path: string; who?: string; issues: string[] })[];
  ids: { kind: string; distinct: number; total: number; top: (Spotted & { value: string })[] }[];
  times: { first: string; last: string } | null;
  /** Packed values that were not opened, because the file has too many. */
  unopened: number;
  /** Random-looking values that could not be identified. */
  unchecked: number;
}

/** List what the text of a log or HAR file holds. Never returns a secret it recognised. */
export function scan(text: string, options?: { now?: number; personal?: boolean }): Promise<ScanResult>;

/** `lines 3, 9 and 41 more`. */
export function places(at: number[], unit: string, max?: number): string;
/** `Text · 120 lines`. */
export function scanTitle(result: ScanResult): string;
/** The requests of a HAR file with their text, secrets included, or null when the text is not a HAR file. */
export function harRequests(text: string): { n: number; method: string; status: number; where: string; at?: string; text: string }[] | null;

export interface Format {
  name: string;
  /** A regular expression in text. Named groups become fields, and are opened in turn. */
  pattern: string;
  description?: string;
  /** An http or https address, with `{0}` for the match or `{group}`. */
  link?: string;
  /** Mask it in `redact` and list it in `scan`. */
  secret?: boolean;
}

/** Replace your own formats. Applies to the whole program. */
export function setFormats(formats: Format[]): void;

/** Replace the .proto schemas. Applies to the whole program. Returns the message names. */
export function setSchemas(texts: string | string[], options?: { /** Read every protobuf value as this message. */ message?: string }): string[];

export interface ProtoField { name: string; [detail: string]: unknown }
/** Parse .proto text without loading it. */
export function parseProto(text: string): {
  messages: Map<string, { name: string; fields: Map<number, ProtoField> }>;
  enums: Map<string, Map<number, string>>;
};

/** What a detector returns. Everything but these three is optional. */
export interface Found {
  kind: Kind;
  label: string;
  /** 0 to 1. The highest wins. Plain text has 0.2, JSON 0.93 and a JWT 0.97. */
  confidence: number;
  summary?: string;
  fields?: Field[];
  warnings?: string[];
  json?: unknown;
  text?: string;
  /** Values to open in turn. `seal` puts an edited one back; without it they are read-only. */
  children?: { label: string; input: string | Uint8Array; seal?: (value: string | Uint8Array) => string | Uint8Array | Promise<string | Uint8Array> }[];
}

/** Add a detector for text. It must be synchronous: a promise counts as no match. Applies to the whole program and cannot be removed. */
export function addDetector(detect: (text: string, context: { now: number }) => Found | null): void;
/** Add a detector for bytes that are not text. `magic` names a file type that was recognised by its first bytes. */
export function addByteDetector(detect: (bytes: Uint8Array, context: { now: number }, magic: string | null) => Found | null | Promise<Found | null>): void;
