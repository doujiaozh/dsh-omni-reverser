/**
 * Omni-Reverser — shared result types.
 *
 * Design rule: every rev_* module is self-contained and takes a Buffer (plus an
 * optional file path for context). The types below are the *shared vocabulary*
 * between the sniffer and the pipeline orchestrator; module-specific report
 * shapes live next to their parsers.
 */

/** Coarse classification of a detected format. */
export type FormatCategory =
  | 'executable'
  | 'archive'
  | 'document'
  | 'image'
  | 'audio'
  | 'video'
  | 'script'
  | 'font'
  | 'database'
  | 'system'
  | 'firmware'
  | 'certificate'
  | 'unknown';

/** A single magic-number match against a file's leading bytes. */
export interface MagicMatch {
  /** Canonical format name, e.g. `PE32+`, `ELF64`, `ZIP`, `PNG`. */
  format: string;
  category: FormatCategory;
  /** Human readable description with useful metadata. */
  description: string;
  /** Byte offset where the signature matched (0 for leading magics). */
  offset: number;
  /** 0..1 — how specific the match is (long/unique magics score higher). */
  confidence: number;
  /** Canonical extension, e.g. `exe`, `elf`, `zip`. */
  ext: string;
  /** Best-guess MIME type. */
  mime: string;
}

/** Output of the magic-number sniffer. */
export interface SniffResult {
  /** Absolute file path (when sniffed from disk). */
  file: string;
  /** File size in bytes. */
  size: number;
  /** Lowercased extension actually on disk, without the dot. */
  extension: string;
  /** Every matching signature, most specific first. */
  matches: MagicMatch[];
  /** Highest-confidence match (may be null for unknown formats). */
  primary: MagicMatch | null;
  /** True when the on-disk extension disagrees with the detected format. */
  mismatch: boolean;
  /** Shannon entropy of the first 512 bytes (0..8). High => packed/encrypted. */
  entropy: number;
  /** First bytes as a hex dump headline. */
  hexHead: string;
  /** Rank-0 reason the file could not be identified, if applicable. */
  note: string;
}

/** Standard severity scale used across all finding-emitting modules. */
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

/** A single analytical finding. */
export interface Finding {
  severity: Severity;
  message: string;
}
