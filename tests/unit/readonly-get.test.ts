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
