/**
 * opnsense_get: a GET-only window onto an allowlisted set of OPNsense API paths.
 *
 * Why it exists: the typed tools do not cover DHCP/DNS settings, firewall rule hit
 * counts, logs or service state. This tool reads those, and nothing else.
 *
 * Safety, in layers (the API user's privileges are still the real boundary):
 *  - only OPNSenseAPIClient.get() is used, so no POST/PUT/DELETE can come from here;
 *  - the path must be in ALLOWED_PATHS exactly, and no path segment may look like a
 *    change, download, export, certificate or key action;
 *  - query keys are restricted to simple names;
 *  - secret-looking fields in the response are replaced with "[hidden]";
 *  - the response is capped in size.
 * It is not in WRITE_TOOL_NAMES, so it stays available in read-only mode.
 */
import type { OPNSenseAPIClient } from '../api/client.js';

// Paths are relative to /api (the client's baseURL). Casing follows the OPNsense
// API reference; a 404 means "not on this OPNsense version", a 403 "missing privilege".
export const ALLOWED_PATHS = new Set<string>([
  // DHCP and DNS
  '/dnsmasq/settings/get',
  '/dnsmasq/settings/search_range',
  '/dnsmasq/settings/get_range',
  '/dnsmasq/leases/search',
  '/dnsmasq/service/status',
  '/kea/dhcpv4/get',
  '/kea/dhcpv4/search_subnet',
  '/kea/dhcpv4/get_subnet',
  '/kea/dhcpv4/search_reservation',
  '/kea/dhcpv4/search_option',
  '/kea/leases4/search',
  '/kea/service/status',
  '/unbound/settings/get',
  // Firewall rules, hit counts, NAT, states, logs
  '/diagnostics/firewall/pf_statistics',
  '/diagnostics/firewall/stats',
  '/diagnostics/firewall/list_rule_ids',
  '/diagnostics/firewall/pf_states',
  '/diagnostics/firewall/log',
  '/diagnostics/firewall/log_filters',
  '/firewall/filter_util/rule_stats',
  '/firewall/filter/search_rule',
  '/firewall/filter/searchRule',
  '/firewall/filter/get_rule',
  '/firewall/filter/get_interface_list',
  '/firewall/d_nat/search_rule',
  '/firewall/d_nat/get_rule',
  '/firewall/source_nat/search_rule',
  '/firewall/source_nat/get',
  '/firewall/source_nat/get_rule',
  '/firewall/one_to_one/search_rule',
  '/firewall/npt/search_rule',
  // Alias contents (name, type, content), so rules that use an alias can be checked
  '/firewall/alias/search_item',
  // Interfaces, routes, ARP/NDP
  '/interfaces/overview/interfacesInfo',
  '/interfaces/overview/get_interface',
  '/interfaces/settings/get',
  '/diagnostics/interface/get_interface_config',
  '/diagnostics/interface/get_interface_names',
  '/diagnostics/interface/get_interface_statistics',
  '/diagnostics/interface/get_routes',
  '/diagnostics/interface/get_arp',
  '/diagnostics/interface/search_arp',
  '/diagnostics/interface/get_ndp',
  '/diagnostics/interface/search_ndp',
  '/diagnostics/interface/get_vip_status',
  // Services and system
  '/core/service/search',
  '/diagnostics/system/system_information',
  '/diagnostics/system/system_time',
]);

// Applied to every path segment after the module name, even for allowlisted paths.
const SEGMENT_DENY =
  /^(set(_\w+)?|add(_\w+)?|del(_\w+)?|delete\w*|toggle\w*|apply|revert|reconfigure|restart|start|stop|reload|flush\w*|kill\w*|reset|download\w*|export\w*|import\w*|backup\w*|\w*cert\w*|\w*key\w*|stream\w*|savepoint|migrat\w*)$/i;

const HIDE_KEYS = /(pass|secret|psk|token|private|apikey|api_key|key$)/i;
const MAX_CHARS = 200_000;

export const READONLY_GET_TOOL = {
  name: 'opnsense_get',
  description:
    'Read-only GET of an allowlisted OPNsense API path (DHCP/DNS settings and leases, firewall rules ' +
    'with hit counts, NAT, firewall log, interfaces, routes, ARP, service status). ' +
    "Pass path '/' to list the allowed paths. Paths are relative to /api, e.g. '/dnsmasq/settings/get'. " +
    'Secret-looking fields are hidden. 403 = the API user lacks that privilege; 404 = not on this version.',
  inputSchema: {
    type: 'object',
    properties: {
      path: { type: 'string', description: "e.g. '/kea/service/status'" },
      query: {
        type: 'object',
        description: 'optional query parameters, e.g. {"current":1,"rowCount":100}',
      },
    },
    required: ['path'],
  },
};

// ---------------------------------------------------------------------------
// opnsense_query: POST *searches* that only read (e.g. the firewall state table).
// OPNsense serves these as POST because they take a JSON filter body. Only the
// paths below are allowed, only these body keys are passed, and the read-only
// guard in the API client must also list the path (see patch.js in the build).
// ---------------------------------------------------------------------------
export const ALLOWED_QUERY_PATHS = new Set<string>([
  '/diagnostics/firewall/query_states',
  '/diagnostics/firewall/query_pf_top',
  '/diagnostics/firewall/query_pf_top_summary',
  '/diagnostics/log/core/kea',
]);
const QUERY_BODY_KEYS = new Set(['current', 'rowCount', 'searchPhrase', 'ruleid', 'severity', 'validFrom']);

export const READONLY_QUERY_TOOL = {
  name: 'opnsense_query',
  description:
    'Read-only POST searches: the firewall state table (/diagnostics/firewall/query_states, query_pf_top, query_pf_top_summary) ' +
    'and the Kea DHCP server log (/diagnostics/log/core/kea). ' +
    "Body keys: current, rowCount, searchPhrase (e.g. '192.168.12.'), ruleid (a rule id from list_rule_ids), severity, validFrom. " +
    "Pass path '/' to list the allowed paths.",
  inputSchema: {
    type: 'object',
    properties: {
      path: { type: 'string' },
      body: { type: 'object', description: 'e.g. {"searchPhrase":"192.168.12.","rowCount":50}' },
    },
    required: ['path'],
  },
};

export async function runReadonlyQuery(
  client: Pick<OPNSenseAPIClient, 'post'>,
  args: { path?: unknown; body?: unknown } | undefined
): Promise<string> {
  const path = String(args?.path ?? '');
  if (path === '/' || path === '') {
    return JSON.stringify({ allowed: [...ALLOWED_QUERY_PATHS].sort() }, null, 2);
  }
  if (!ALLOWED_QUERY_PATHS.has(path)) {
    return JSON.stringify({ error: `path not in the query allowlist: ${path}` }, null, 2);
  }
  const body: Record<string, unknown> = {};
  const given = args?.body;
  if (given !== undefined && given !== null) {
    if (typeof given !== 'object' || Array.isArray(given)) {
      return JSON.stringify({ error: 'body must be an object' }, null, 2);
    }
    for (const [k, v] of Object.entries(given as Record<string, unknown>)) {
      if (!QUERY_BODY_KEYS.has(k)) return JSON.stringify({ error: `body key not allowed: ${k}` }, null, 2);
      if (typeof v !== 'string' && typeof v !== 'number') {
        return JSON.stringify({ error: `body value for ${k} must be a string or number` }, null, 2);
      }
      body[k] = v;
    }
  }
  try {
    const data = await client.post(path, body);
    let text = JSON.stringify(scrub(data), null, 2);
    if (text.length > MAX_CHARS) text = text.slice(0, MAX_CHARS) + '\n...[truncated]';
    return text;
  } catch (e: any) {
    return JSON.stringify(
      {
        error: `request failed (${e?.statusCode ?? 'unknown'}) for ${path}`,
        hint: '403 = the API user lacks the privilege (or the read-only guard in the build does not list this path)',
      },
      null,
      2
    );
  }
}

function scrub(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(scrub);
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const present = !(v === null || v === '' || (Array.isArray(v) && v.length === 0));
      out[k] = HIDE_KEYS.test(k) && present ? '[hidden]' : scrub(v);
    }
    return out;
  }
  return value;
}

export function checkPath(path: string): string | null {
  if (!ALLOWED_PATHS.has(path)) return `path not in the allowlist: ${path}`;
  for (const seg of path.split('/').slice(2)) {
    if (SEGMENT_DENY.test(seg)) return `path segment refused by the deny list: ${seg}`;
  }
  return null;
}

export function buildQuery(query: unknown): string | { error: string } {
  if (query === undefined || query === null) return '';
  if (typeof query !== 'object' || Array.isArray(query)) return { error: 'query must be an object' };
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(query as Record<string, unknown>)) {
    if (!/^[A-Za-z0-9_.-]{1,40}$/.test(k)) return { error: `query key not allowed: ${k}` };
    params.append(k, String(v));
  }
  const s = params.toString();
  return s ? `?${s}` : '';
}

export async function runReadonlyGet(
  client: Pick<OPNSenseAPIClient, 'get'>,
  args: { path?: unknown; query?: unknown } | undefined
): Promise<string> {
  const path = String(args?.path ?? '');
  if (path === '/' || path === '') {
    return JSON.stringify({ allowed: [...ALLOWED_PATHS].sort() }, null, 2);
  }
  const bad = checkPath(path);
  if (bad) return JSON.stringify({ error: bad }, null, 2);
  const qs = buildQuery(args?.query);
  if (typeof qs !== 'string') return JSON.stringify(qs, null, 2);
  try {
    const data = await client.get(path + qs);
    let text = JSON.stringify(scrub(data), null, 2);
    if (text.length > MAX_CHARS) text = text.slice(0, MAX_CHARS) + '\n...[truncated]';
    return text;
  } catch (e: any) {
    const code = e?.statusCode ?? 'unknown';
    return JSON.stringify(
      {
        error: `request failed (${code}) for ${path}`,
        hint: '403 = the API user lacks the privilege; 404 = not on this OPNsense version',
      },
      null,
      2
    );
  }
}
