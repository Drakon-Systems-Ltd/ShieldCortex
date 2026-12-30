/**
 * Local or outside, for the host name or address a call contacts. Decided from
 * the parsed host only, never from text beside it.
 */

export type Place = 'local' | 'outside' | 'unknown';

/** The guard's own pattern for a local address. */
export const LOCAL_TEXT_RE = /\b(localhost|127\.0\.0\.1|0\.0\.0\.0|::1|10\.\d|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)\b/i;
/** The public-looking name that test takes for an outside one. */
const OUTSIDE_NAME_RE = /[a-z0-9.-]+\.[a-z]{2,}\b/i;
const LOCAL_V4_RE = /^(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0$)/;
/** Stands for text only the shell can know. */
export const UNKNOWN_PART = '\0';
/** No host name is longer. */
const MAX_HOST = 1_024;
const MAX_ADDRESS = 8_192;

/** Local or outside, for one host name or address without port or user. */
export function placeOfHost(raw: string): Place {
  let host = raw.trim().toLowerCase();
  if (host.length > MAX_HOST) return 'unknown';
  try {
    if (host.includes(':')) {
      const v6 = /^\[?([0-9a-f:.]+)(?:%[\w.%-]*)?\]?$/.exec(host);
      if (!v6) return 'unknown';
      host = new URL(`http://[${v6[1]}]/`).hostname.slice(1, -1);
      if (host === '::1') return 'local';
      const mapped = /^::ffff:([0-9a-f]+):([0-9a-f]+)$/.exec(host);
      if (mapped) {
        const [hi, lo] = [parseInt(mapped[1]!, 16), parseInt(mapped[2]!, 16)];
        return LOCAL_V4_RE.test(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`) ? 'local' : 'outside';
      }
      // Private and link-local ranges, as far as the guard's test takes them.
      return /^f(?:[cd]|e[89ab])/.test(host) && LOCAL_TEXT_RE.test(raw) ? 'local' : 'outside';
    }
    // `192.168.1.$i`: three numbers of a local range, and a last one that is counted.
    if (/^(?:\d+\.){3}\0$/.test(host) && LOCAL_V4_RE.test(host)) return 'local';
    if (!/^[^\s$`{}*?\\/#@[\]<>|]+$/.test(host) || host.includes(UNKNOWN_PART)) return 'unknown';
    host = new URL(`http://${host}/`).hostname.replace(/\.$/, '');
  } catch { return 'unknown'; }
  if (host === 'localhost' || host.endsWith('.localhost')) return 'local';
  return /^\d+(?:\.\d+){3}$/.test(host) && LOCAL_V4_RE.test(host) ? 'local' : 'outside';
}

/** Suffixes that are reserved for names on a private network, and `<name>.<namespace>.svc` of a cluster. */
const PRIVATE_NAME_RE = /\.(?:internal|local|localhost|test|home\.arpa)$|^[^.]+\.[^.]+\.svc$/;
/** The parts of the unique local range in which vendors document metadata services. */
const METADATA_V6_RE = /^(?:fd00:(?:ec2|c1|42|a9fe)|fd20:ce):/;
const HOST_LABELS_RE = /^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*$/;
/** A decimal number up to 255, as a dotted quad writes it. */
const OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const DOTTED_QUAD_RE = new RegExp(`^${OCTET}(?:\\.${OCTET}){3}$`);

/**
 * True for a host that is reserved for a private network or by default resolves
 * in one: loopback, `0.0.0.0`, a private address, a name under a reserved private
 * suffix, a service in a cluster namespace, or a name of one label. Stricter
 * than `placeOfHost`: an address counts only as a plain dotted quad or as IPv6.
 * Link-local addresses and metadata services do not count.
 */
export function isPrivateHost(raw: string): boolean {
  const host = raw.toLowerCase();
  if (host.length > MAX_HOST) return false;
  if (host.startsWith('[')) {
    try {
      const v6 = new URL(`http://${host}/`).hostname.slice(1, -1);
      if (v6 === '::1') return true;
      return /^f[cd][0-9a-f]{2}:/.test(v6) && !METADATA_V6_RE.test(v6);
    } catch { return false; }
  }
  if (DOTTED_QUAD_RE.test(host)) return LOCAL_V4_RE.test(host);
  if (!HOST_LABELS_RE.test(host) || /^(?:metadata|instance-data)(?:\.|$)/.test(host)) return false;
  if (host.includes('.')) return PRIVATE_NAME_RE.test(host);
  return /[a-z]/.test(host) && !/^0x[0-9a-f]*$/.test(host);              // a number in hex is an address
}

/** The part of a URL that holds user, host and port, and the path after it. The scheme may be missing. */
export function splitAddress(url: string): { authority: string; path: string } {
  const scheme = /^(?:[a-z][a-z0-9+.-]{0,32}:)?\/{1,3}/i.exec(url)?.[0] ?? '';
  const rest = url.slice(scheme.length);
  const authority = /^[^/?#]*/.exec(rest)![0];
  return { authority, path: /^[^?#]*/.exec(rest.slice(authority.length))![0] };
}
const authorityOf = (url: string): string => splitAddress(url).authority;

/** The host of a URL as a client reads it: as written, without user and port.
 *  Null when it cannot be told. */
export function hostOfUrl(raw: string): string | null {
  const authority = authorityOf(raw.trim());
  if (authority.includes('\\')) return null;               // clients disagree on where the host ends
  const host = authority.slice(authority.lastIndexOf('@') + 1);
  // After the bracket only a port may follow.
  if (host.startsWith('[')) return /^(\[[^\]]*\])(?::[\d\0]*)?$/.exec(host)?.[1] ?? null;
  const port = host.lastIndexOf(':');
  return port < 0 ? host : host.slice(0, port);
}

/** Local or outside, for a URL as a client reads it. */
export function placeOfUrl(raw: string): Place {
  if (/^file:\//i.test(raw.trim())) return 'local';
  const host = hostOfUrl(raw);
  return host === null ? 'unknown' : placeOfHost(host);
}

/** True when a structured destination (a URL, a host, or a list of mail addresses) names an outside one. */
export function addressIsOutside(value: string): boolean {
  const text = value.trim().slice(0, MAX_ADDRESS);
  const urlIsOutside = (url: string): boolean => {
    const split = authorityOf(url);
    // Clients disagree on the host: any outside name in it counts.
    if (split.includes('\\') && OUTSIDE_NAME_RE.test(split.slice(0, MAX_HOST))) return true;
    const plain = url.replace(/\\/g, '/');                 // as a browser or fetch reads it
    return placeOfUrl(plain) !== 'local' && OUTSIDE_NAME_RE.test(authorityOf(plain).slice(0, MAX_HOST));
  };
  if (/^(?:[a-z][a-z0-9+.-]{0,32}:)?[\\/]{2}/i.test(text) && !/\s/.test(text)) return urlIsOutside(text);
  const parts = text.split(/^mailto:/i.test(text) ? /[\s,;<>"()?&=]+/ : /[\s,;<>"()]+/).filter(Boolean);
  const addresses = parts.filter(p => p.includes('@') || p.includes('://'));
  return (addresses.length > 0 ? addresses : parts).some(p => {
    if (p.includes('://') || !p.includes('@')) return urlIsOutside(p);
    const host = p.slice(p.lastIndexOf('@') + 1).slice(0, MAX_HOST);
    return OUTSIDE_NAME_RE.test(host) && placeOfHost(host) !== 'local';
  });
}
