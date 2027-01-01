/**
 * A search that goes through folders says so on the card: the guard doesn't look at the
 * disk, so a path there can be a file or a folder. Nothing in these cases is run.
 */
import { describe, it, expect } from '@jest/globals';
import { describeAction } from '../approval-card.js';

const line = (command: string): string => describeAction({ tool: 'Bash', input: { command }, signals: [] }).text;

describe('a search that goes through folders', () => {
  it.each([
    ['grep -r needle ~', '~'],
    ['grep -R needle ~/', '~/'],
    ['grep -rn needle /home', '/home'],
    ['grep -lir needle ./src', './src'],
    ['grep -r -e needle ./src', './src'],
    ['egrep -r needle ./src', './src'],
    ['grep --recursive needle ./src', './src'],
    ['grep --dereference-recursive needle ./src', './src'],
    ['grep -d recurse needle ./src', './src'],
    ['grep -drecurse needle ./src', './src'],
    ['grep --directories=recurse needle ./src', './src'],
    ['grep -d skip -r needle ./src', './src'],
    ['grep --dir=recurse needle ./src', './src'],
    ['grep -rA3 needle ./src', './src'],
    ['rg needle ~', '~'],
    ['rg -lF needle notes.txt', 'notes.txt'],
    ['rg -rnew needle ./src', './src'],
    ['ag needle ./src', './src'],
    ['ag -fi needle ./src', './src'],
    ['ack needle ./src', './src'],
  ])('%s', (command, path) => {
    expect(line(command)).toBe(`Search a file/folder: "${path}"`);
  });

  it('several paths are files or folders', () => {
    expect(line('grep -r needle ./src ~/.ssh')).toBe('Search 2 files/folders, one of them in your SSH folder: "~/.ssh"');
    expect(line('rg needle ./src ./docs ./test')).toBe('Search 3 files/folders, one of them: "./src"');
  });
});

describe('a card never gets longer', () => {
  it.each(['./src', '~/.ssh/regions/london/customer/service/known_hosts', './a ./b', './a ~/.ssh ./b'])('%s', (paths) => {
    expect(line(`grep -r needle ${paths}`).length).toBeLessThanOrEqual(line(`grep needle ${paths}`).length);
  });
});

describe('a held search', () => {
  it('changes nothing but the text', () => {
    const held = (command: string) => describeAction({ tool: 'Bash', input: { command }, signals: ['touch-sensitive-path'] });
    expect(held('rg -l needle ~/.ssh')).toEqual({ text: 'Search a file/folder in your SSH folder: "~/.ssh"', confident: true, doubts: [], actionClass: 'search:ssh' });
    expect(held('grep needle ~/.ssh/config')).toEqual({ text: 'Search inside a file in your SSH folder: "~/.ssh/config"', confident: true, doubts: [], actionClass: 'search:ssh' });
  });
});

describe('a plain grep keeps its text', () => {
  it.each([
    ['grep needle notes.txt', 'Search inside a file: "notes.txt"'],
    ['grep -n needle notes.txt', 'Search inside a file: "notes.txt"'],
    ['grep -e -r notes.txt', 'Search inside a file: "notes.txt"'],
    ['grep -d skip needle notes.txt', 'Search inside a file: "notes.txt"'],
    ['grep -r --directories=skip needle notes.txt', 'Search inside a file: "notes.txt"'],
    ['grep -r --dir=skip needle notes.txt', 'Search inside a file: "notes.txt"'],
    ['grep -A3 needle notes.txt', 'Search inside a file: "notes.txt"'],
    ['grep --regexp=-r notes.txt', 'Search inside a file: "notes.txt"'],
    ['grep needle a.txt b.txt', 'Search inside 2 files, including one: "a.txt"'],
  ])('%s', (command, expected) => {
    expect(line(command)).toBe(expected);
  });

  it('a search without a path names none', () => {
    expect(line('grep -r needle')).toBe('Search inside files (grep)');
    expect(line('rg needle')).toBe('Search inside files (rg)');
  });
});
