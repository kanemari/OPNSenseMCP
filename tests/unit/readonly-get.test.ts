import { describe, it, expect, vi } from 'vitest';
import {
  ALLOWED_PATHS,
  checkPath,
  buildQuery,
  runReadonlyGet,
  READONLY_GET_TOOL,
} from '../../src/tools/readonly-get';

const fakeClient = (data: unknown = { rows: [] }) => {
  const get = vi.fn(async (_p: string) => data);
  return { get } as any;
};

describe('opnsense_get allowlist', () => {
  it('lets every allowlisted path through the deny list', () => {
    const refused = [...ALLOWED_PATHS].filter(p => checkPath(p));
    expect(refused).toEqual([]);
  });

  it.each([
    '/firewall/filter/toggle_rule/abc',
    '/dnsmasq/service/restart',
    '/dnsmasq/settings/set',
    '/core/backup/download/this',
    '/firewall/alias/export',
    '/../etc/passwd',
    '/api/dnsmasq/settings/get',
    '',
  ])('refuses %s without calling the client', async p => {
    const c = fakeClient();
    const out = JSON.parse(await runReadonlyGet(c, { path: p || 'x' }));
    expect(out.error).toBeTruthy();
    expect(c.get).not.toHaveBeenCalled();
  });

  it('is not a write tool and takes only a path and a query', () => {
    expect(Object.keys(READONLY_GET_TOOL.inputSchema.properties).sort()).toEqual(['path', 'query']);
  });
});

describe('opnsense_get requests', () => {
  it('sends one GET with the query appended', async () => {
    const c = fakeClient();
    await runReadonlyGet(c, { path: '/dnsmasq/leases/search', query: { current: 1, rowCount: 5 } });
    expect(c.get).toHaveBeenCalledTimes(1);
    expect(c.get).toHaveBeenCalledWith('/dnsmasq/leases/search?current=1&rowCount=5');
  });

  it('rejects odd query keys and non-object queries', () => {
    expect(buildQuery({ 'a b': 1 })).toEqual({ error: 'query key not allowed: a b' });
    expect(buildQuery(['x'])).toEqual({ error: 'query must be an object' });
    expect(buildQuery(undefined)).toBe('');
  });

  it("lists the allowlist for '/'", async () => {
    const c = fakeClient();
    const out = JSON.parse(await runReadonlyGet(c, { path: '/' }));
    expect(out.allowed.length).toBe(ALLOWED_PATHS.size);
    expect(c.get).not.toHaveBeenCalled();
  });

  it('hides secret-looking fields but keeps empty ones as they are', async () => {
    const c = fakeClient({ a: { password: 'p', apikey: 'k', name: 'n', secret: '' } });
    const out = JSON.parse(await runReadonlyGet(c, { path: '/kea/service/status' }));
    expect(out.a).toEqual({ password: '[hidden]', apikey: '[hidden]', name: 'n', secret: '' });
  });

  it('reports a failing request with its status and a hint, not the raw error', async () => {
    const c = { get: vi.fn(async () => { throw Object.assign(new Error('boom: token=abc'), { statusCode: 403 }); }) } as any;
    const text = await runReadonlyGet(c, { path: '/kea/service/status' });
    const out = JSON.parse(text);
    expect(out.error).toContain('403');
    expect(text).not.toContain('token=abc');
  });

  it('truncates very large responses', async () => {
    const c = fakeClient({ blob: 'x'.repeat(300_000) });
    const text = await runReadonlyGet(c, { path: '/kea/service/status' });
    expect(text.length).toBeLessThan(210_000);
    expect(text).toContain('[truncated]');
  });
});

import { ALLOWED_QUERY_PATHS, runReadonlyQuery, READONLY_QUERY_TOOL } from '../../src/tools/readonly-get';

describe('opnsense_query (read-only POST searches)', () => {
  const fakePost = (data: unknown = { rows: [] }) => ({ post: vi.fn(async (_p: string, _b: unknown) => data) }) as any;

  it('only allows the state-table searches and the Kea log', () => {
    expect([...ALLOWED_QUERY_PATHS].sort()).toEqual([
      '/diagnostics/firewall/query_pf_top',
      '/diagnostics/firewall/query_pf_top_summary',
      '/diagnostics/firewall/query_states',
      '/diagnostics/log/core/kea',
    ]);
    expect(Object.keys(READONLY_QUERY_TOOL.inputSchema.properties).sort()).toEqual(['body', 'path']);
  });

  it.each([
    '/diagnostics/firewall/kill_states',
    '/diagnostics/firewall/flush_states',
    '/diagnostics/firewall/del_state',
    '/firewall/filter/add_rule',
    '/diagnostics/firewall/query_states/extra',
    '/diagnostics/log/core/kea/clear',
    '/diagnostics/log/core/firewall',
  ])('refuses %s without sending anything', async p => {
    const c = fakePost();
    const out = JSON.parse(await runReadonlyQuery(c, { path: p }));
    expect(out.error).toBeTruthy();
    expect(c.post).not.toHaveBeenCalled();
  });

  it('passes only the permitted body keys', async () => {
    const c = fakePost();
    await runReadonlyQuery(c, { path: '/diagnostics/firewall/query_states', body: { searchPhrase: '192.168.12.', rowCount: 50 } });
    expect(c.post).toHaveBeenCalledWith('/diagnostics/firewall/query_states', { searchPhrase: '192.168.12.', rowCount: 50 });
  });

  it('rejects unknown body keys and non-scalar values', async () => {
    const c = fakePost();
    expect(JSON.parse(await runReadonlyQuery(c, { path: '/diagnostics/firewall/query_states', body: { filter: 'x' } })).error).toContain('not allowed');
    expect(JSON.parse(await runReadonlyQuery(c, { path: '/diagnostics/firewall/query_states', body: { ruleid: { a: 1 } } })).error).toContain('string or number');
    expect(c.post).not.toHaveBeenCalled();
  });
});

describe('alias contents', () => {
  it('allows only the alias search, not export, set, add, delete or get_item writes', async () => {
    expect(ALLOWED_PATHS.has('/firewall/alias/search_item')).toBe(true);
    expect(checkPath('/firewall/alias/search_item')).toBeNull();
    for (const p of [
      '/firewall/alias/export',
      '/firewall/alias/import',
      '/firewall/alias/add_item',
      '/firewall/alias/set_item/abc',
      '/firewall/alias/del_item/abc',
      '/firewall/alias/reconfigure',
      '/firewall/alias/toggle_item/abc',
    ]) {
      expect(checkPath(p)).toBeTruthy();
    }
  });

  it('sends one GET with the paging query', async () => {
    const c = fakeClient();
    await runReadonlyGet(c, { path: '/firewall/alias/search_item', query: { current: 1, rowCount: 50 } });
    expect(c.get).toHaveBeenCalledTimes(1);
    expect(c.get).toHaveBeenCalledWith('/firewall/alias/search_item?current=1&rowCount=50');
  });
});

it('uses the Kea lease path that exists on current OPNsense', () => {
  expect(ALLOWED_PATHS.has('/kea/leases4/search')).toBe(true);
  expect(ALLOWED_PATHS.has('/kea/leases/search')).toBe(false);
});
