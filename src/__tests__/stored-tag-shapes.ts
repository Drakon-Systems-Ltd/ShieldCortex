/**
 * The shapes a stored `tags` value can have, for the suites on damaged tags.
 * `kept` is what a reader gets from it. `damaged` says whether that loses something.
 */
export interface TagShape {
  name: string;
  /** Text as it is in the column, bytes, or NULL. */
  stored: string | Buffer | null;
  kept: string[];
  damaged: boolean;
  /** JSON, but neither a list nor text: deduplicateMemories and consolidateMemories do not merge a pair with such tags. */
  apart?: true;
}

/** The text entry that the readable shapes share with the good row beside them. */
export const SHARED_TAG = 'harbour';

/** Values at the edges of the rule. SQLite reads some of them in another way than JavaScript does. */
export const ODD_SHAPES: TagShape[] = [
  { name: 'list nested deeper than SQLite reads', stored: `["harbour",${'['.repeat(1000)}0${']'.repeat(1000)}]`, kept: ['harbour'], damaged: true },
  { name: 'good list, then a NUL and more text', stored: '["harbour"]\0junk', kept: [], damaged: true },
  { name: 'mixed list with an unpaired surrogate', stored: '["\\ud800",42,"harbour"]', kept: ['\ud800', 'harbour'], damaged: true },
  { name: 'text and a number', stored: '["harbour",5]', kept: ['harbour'], damaged: true },
  { name: 'no bytes', stored: Buffer.alloc(0), kept: [], damaged: true },
  { name: 'blank bytes', stored: Buffer.from(' '), kept: [], damaged: true },
];

export const TAG_SHAPES: TagShape[] = [
  { name: 'good list', stored: '["harbour","boats"]', kept: ['harbour', 'boats'], damaged: false },
  { name: 'plain text', stored: 'harbour, boats', kept: [], damaged: true },
  { name: 'empty text', stored: '', kept: [], damaged: false },
  { name: 'SQL NULL', stored: null, kept: [], damaged: false },
  { name: 'JSON null', stored: 'null', kept: [], damaged: false, apart: true },
  { name: 'JSON string', stored: '"harbour"', kept: [], damaged: true },
  { name: 'number', stored: '5', kept: [], damaged: true, apart: true },
  { name: 'object', stored: '{"a":"harbour"}', kept: [], damaged: true, apart: true },
  { name: 'list with text and other values', stored: '["harbour",5,null,{"x":1},"boats"]', kept: ['harbour', 'boats'], damaged: true },
  { name: 'list of numbers', stored: '[5]', kept: [], damaged: true },
  { name: 'nested list', stored: '[["harbour"]]', kept: [], damaged: true },
  ...ODD_SHAPES,
];

const twice = (value: unknown): string => JSON.stringify(JSON.stringify(value));
const NI_NUMBER = 'QQ123456C';
const SSN = 123456789;

/** All shapes for the merges of long-term memories: the ones above, and more that differ only there. */
export const PAIR_SHAPES: Array<Pick<TagShape, 'name' | 'stored' | 'apart'>> = [
  ...TAG_SHAPES,
  { name: 'JSON null with spaces', stored: ' null ', apart: true },
  { name: 'JSON true', stored: 'true', apart: true },
  { name: 'JSON false', stored: 'false', apart: true },
  { name: 'zero', stored: '0', apart: true },
  { name: 'negative number', stored: '-1.5', apart: true },
  { name: 'empty object', stored: '{}', apart: true },
  { name: 'object with a length', stored: '{"length":2,"0":"a"}', apart: true },
  { name: 'object with an identifier', stored: JSON.stringify({ ssn: SSN }), apart: true },
  { name: 'bytes of an object', stored: Buffer.from('{"a":1}'), apart: true },
  { name: 'bytes of JSON null', stored: Buffer.from('null'), apart: true },
  { name: 'bytes of a number', stored: Buffer.from('5'), apart: true },
  { name: 'empty list', stored: '[]' },
  { name: 'good list with an identifier', stored: JSON.stringify(['hr', `NINO ${NI_NUMBER}`]) },
  { name: 'plain text with an identifier', stored: `hr, NINO ${NI_NUMBER}` },
  { name: 'list that is cut off', stored: '["hr",' },
  { name: 'object that is cut off', stored: '{"a":' },
  { name: 'blank text', stored: ' ' },
  { name: 'empty JSON string', stored: '""' },
  { name: 'JSON string with an identifier', stored: JSON.stringify(`NINO ${NI_NUMBER}`) },
  { name: 'list encoded twice', stored: twice(['hr', { ni_number: NI_NUMBER }]) },
  { name: 'object encoded twice', stored: twice({ ssn: SSN }) },
  { name: 'text encoded twice', stored: twice(`NINO ${NI_NUMBER}`) },
  { name: 'JSON null encoded twice', stored: twice(null) },
  { name: 'list with an object and an identifier', stored: JSON.stringify(['hr', { ssn: SSN }]) },
  { name: 'list of JSON null', stored: '[null]' },
  { name: 'bytes of a list', stored: Buffer.from('["hr"]') },
  { name: 'bytes that are not UTF-8', stored: Buffer.from([0xff, 0xfe]) },
];
