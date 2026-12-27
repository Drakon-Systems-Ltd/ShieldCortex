/**
 * How the stored `tags` of a memory are read, and what a write that keeps them works on.
 *
 * The value is good when it is a JSON list with only text in it. In a list that
 * also holds other things, the text entries count, in their order. Anything else
 * (not JSON, empty, NULL, bytes, or JSON that is not a list) means no tags.
 *
 * `readStoredTags` is the rule. SQL only recognises a good list and passes it
 * on; it hands every other value to that same function.
 */
import type Database from 'better-sqlite3';

export interface StoredTags {
  tags: string[];
  /** The text to store for these tags: a good list exactly as it was. */
  stored: string;
  /** Reading the value loses something. NULL, blank text and JSON null hold no tags, so they lose nothing. */
  damaged: boolean;
}

const BLANK = /^[\t\n\v\f\r ]*$/;
const none = (damaged: boolean): StoredTags => ({ tags: [], stored: '[]', damaged });

/** The rule, for a value as it comes from the database. */
export function readStoredTags(value: unknown): StoredTags {
  if (value === null || value === undefined) return none(false);
  if (typeof value !== 'string') return none(true);
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    return none(!BLANK.test(value));
  }
  if (!Array.isArray(parsed)) return none(parsed !== null);
  const tags = parsed.filter((entry): entry is string => typeof entry === 'string');
  if (tags.length === parsed.length) return { tags, stored: value, damaged: false };
  return { tags, stored: JSON.stringify(tags), damaged: true };
}

/** Only the tags of a value that was already read from the database. */
export function parseStoredTags(value: unknown): string[] {
  return readStoredTags(value).tags;
}

/** Tags in the form the redaction takes. At runtime an entry can be any JSON value. */
type TagsForRedaction = string[] | string | null;

/*
 * Why a write does not use the rule above.
 *
 * The redaction decides about a whole record: what it finds in the tags also
 * counts for the title and the text beside them, and for the level. So a write
 * that keeps the stored tags shows it the value as it is stored, and not only
 * the part that can be read. What is stored again keeps the damaged part of a
 * list too, redacted: the marker left there is what makes a later edit of the
 * same memory redact again.
 *
 * These values are for the redaction and the column only. They never become the
 * tags of a `Memory`.
 */

const asRedacted = (redacted: unknown): string[] => redacted as string[];

/** The stored tags for an edit that does not replace them. */
export function storedTagsForEdit(value: unknown): {
  seen: TagsForRedaction;
  /** What to store when the redaction changed `seen`. */
  toStore: (redacted: unknown) => string[];
} {
  if (value === null || value === undefined || value === '') return { seen: [], toStore: asRedacted };
  try {
    // JSON of any shape keeps its shape. A text stays a text, so that a list
    // which was encoded twice is still opened by the redaction.
    return { seen: JSON.parse(value as string) as TagsForRedaction, toStore: asRedacted };
  } catch {
    // Not JSON: seen as the plain text it is. Such a text holds no tags.
    return { seen: String(value), toStore: () => [] };
  }
}

/**
 * The stored tags of memories that are merged into one: the entries of all
 * lists, each once and in order, and after them the values that are not a list.
 * Those are only seen. What is stored is the redacted list part, found by its
 * place, because a marker can stand where a value was that is not a tag.
 */
export function storedTagsForMerge(...values: unknown[]): {
  seen: string[];
  toStore: (redacted: string[]) => string[];
} {
  const entries = new Set<string>();
  const others: string[] = [];
  for (const value of values) {
    const { seen } = storedTagsForEdit(value);
    if (Array.isArray(seen)) for (const entry of seen) entries.add(entry);
    else if (seen !== null) others.push(seen);
  }
  return { seen: [...entries, ...others], toStore: (redacted) => redacted.slice(0, entries.size) };
}

/**
 * The value is JSON, but neither a list nor text: an object, a number, true,
 * false or null.
 *
 * deduplicateMemories and consolidateMemories leave a pair of long-term memories
 * alone when one of the two has such tags. They never merged such a pair before
 * 5.32.1, and a merge can delete one of the two, so the pair stays apart. A merge
 * by hand does not ask this. To find the same pairs, the value is read
 * as it was then, and not by the rule above: bytes count by the text in them,
 * and NULL and empty text as an empty list.
 */
export function isJsonButNoListOrText(value: unknown): boolean {
  try {
    const parsed: unknown = JSON.parse((value as string) || '[]');
    return !Array.isArray(parsed) && typeof parsed !== 'string';
  } catch {
    return false;
  }
}

const SQL_FUNCTION = 'shieldcortex_stored_tags';
const connectionsWithRule = new WeakSet<Database.Database>();

/**
 * SQL for the good list as JSON text. A value that is already good is returned unchanged.
 *
 * `db` must be the connection that runs the query. An SQL function belongs to
 * one connection, so the rule is registered on it here: this SQL cannot be
 * built without the function that it calls being there.
 *
 * `expr` goes into the SQL as it is. It is only ever a constant in the code, a
 * column or a named parameter, and never a value from outside.
 */
export function storedTagsSql(db: Database.Database, expr: string): string {
  if (!connectionsWithRule.has(db)) {
    db.function(SQL_FUNCTION, { deterministic: true }, (value: unknown) => readStoredTags(value).stored);
    connectionsWithRule.add(db);
  }
  // Nested, so that the JSON functions only ever see text that is JSON. SQLite
  // reads such text only up to a NUL, so one with a NUL in it is not good here.
  // json_each has an alias: `memories` has a `type` column too.
  return `(CASE WHEN
    CASE WHEN typeof(${expr}) = 'text' AND instr(${expr}, char(0)) = 0 THEN
      CASE WHEN json_valid(${expr}) THEN
        CASE WHEN json_type(${expr}) = 'array' THEN
          NOT EXISTS (SELECT 1 FROM json_each(${expr}) AS entry WHERE entry.type <> 'text')
        END
      END
    END
  THEN ${expr} ELSE ${SQL_FUNCTION}(${expr}) END)`;
}
