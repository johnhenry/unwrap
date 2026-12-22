import type { Layer, Difference, Redacted, ScanResult } from './index.mjs';

export interface PlainLayer {
  kind: string;
  label: string;
  /** Where it was found in its parent. */
  from?: string;
  summary?: string;
  fields: { name: string; value: string; status?: 'good' | 'warning' | 'bad' }[];
  warnings?: string[];
  json?: unknown;
  text?: string;
  input?: string;
  /** The content of a binary layer. */
  base64?: string;
  /** Kinds to pass as `as`. */
  alternatives?: string[];
  children?: PlainLayer[];
}

export interface RenderOptions {
  /** Add terminal colours. */
  color?: boolean;
  /** Do not shorten long values. */
  full?: boolean;
}

/** A tree without functions or parent links, ready for JSON.stringify. */
export function toPlain(tree: Layer): PlainLayer;
/** Text for a terminal. `width` wraps the lines. */
export function renderTree(tree: Layer, options?: RenderOptions & { width?: number }): string;
export function renderDiff(difference: Difference, options?: RenderOptions): string;
/** The report that goes with redacted text. */
export function renderRedaction(result: Redacted, options?: { color?: boolean }): string;
export function renderScan(result: ScanResult, options?: RenderOptions): string;
/** Show control, invisible and text-reversing characters as escapes, so decoded data cannot drive a terminal. */
export function safe(text: unknown): string;
/** Make a function that colours text, or returns it unchanged when `on` is false. */
export function painter(on: boolean): (style: 'bold' | 'dim' | 'red' | 'green' | 'yellow' | 'cyan', text: string) => string;
