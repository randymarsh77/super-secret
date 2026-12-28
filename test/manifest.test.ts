import assert from 'node:assert/strict';
import { test } from 'node:test';
import { resolveManifest, selectSecrets, splitIdsAndKeys, validateManifest, type ManifestConfig } from '../src/manifest.ts';
import { boundKeys } from '../src/types.ts';

const good: ManifestConfig = {
	store: { kind: 'op', vault: 'v', item: 'production' },
	targets: { gh: { kind: 'github', repo: 'o/r' }, cf: { kind: 'cloudflare', cwd: 'worker' } },
	secrets: [
		{ id: 'token', keys: ['TOKEN'], targets: { gh: true, cf: { TOKEN: 'WORKER_TOKEN' } }, rotator: { kind: 'generated', length: 40 } },
		{ id: 'id', keys: ['PROJECT_ID'], rotator: { kind: 'static' } },
		{ id: 'pat', keys: ['PAT'], rotator: { kind: 'manual', create: 'GitHub → tokens', probe: { kind: 'github-token' } } },
	],
};

test('validateManifest accepts a good manifest', () => {
	assert.deepEqual(validateManifest(good), []);
});

test('validateManifest names each problem', () => {
	const errors = validateManifest({
		store: { kind: 'op', vault: '', item: 'x' },
		targets: { Bad: { kind: 'github', repo: 'o/r' } },
		secrets: [
			{ id: 'a', keys: ['K'], targets: { nope: true }, rotator: { kind: 'manual' } as never },
			{ id: 'a', keys: ['K', 'bad key'], rotator: { kind: 'generated' } },
			{ id: 'w', keys: ['W'], targets: { Bad: { Z: 'W' } }, rotator: { kind: 'stripe-webhook-secret' } as never },
		],
	} as ManifestConfig);
	for (const needle of ['store.vault', 'target "Bad"', 'target "nope" is not defined', 'manual rotator needs', 'duplicate id', 'already belongs to a', 'must be [A-Za-z0-9_-]', 'maps Z', 'needs `url`'])
		assert.ok(errors.some((e) => e.includes(needle)), `missing error about ${needle}: ${errors.join(' | ')}`);
});

test('resolveManifest builds targets and rotators; boundKeys honours renames', () => {
	const { targets, secrets } = resolveManifest(good);
	assert.deepEqual(Object.keys(targets).sort(), ['cf', 'gh']);
	assert.equal(targets.gh!.readable, false);
	const token = secrets.find((s) => s.id === 'token')!;
	assert.deepEqual(boundKeys(token, 'gh'), { TOKEN: 'TOKEN' });
	assert.deepEqual(boundKeys(token, 'cf'), { TOKEN: 'WORKER_TOKEN' });
	assert.deepEqual(boundKeys(token, 'none'), {});
	assert.equal(secrets.find((s) => s.id === 'id')!.rotator.static, true);
	assert.equal(secrets.find((s) => s.id === 'pat')!.rotator.manual, true);
	assert.deepEqual(selectSecrets(secrets, ['pat']).map((s) => s.id), ['pat']);
	assert.throws(() => selectSecrets(secrets, ['zzz']), /unknown secret id/);
});

const hyphened = (over: Partial<ManifestConfig>, targets?: ManifestConfig['secrets'][number]['targets']): ManifestConfig => ({
	store: { kind: 'op', vault: 'v', item: 'host', layout: 'flat' },
	targets: { gh: { kind: 'github', repo: 'o/r' } },
	secrets: [{ id: 'session', keys: ['api-url', 'session-token'], targets, rotator: { kind: 'static' } }],
	...over,
});

test('a 1Password key may have hyphens; a target or an env store needs an env var name', () => {
	assert.deepEqual(validateManifest(hyphened({})), []);
	assert.deepEqual(validateManifest(hyphened({}, { gh: { 'session-token': 'SESSION_TOKEN' } })), []);
	assert.equal(validateManifest(hyphened({}, { gh: true })).filter((e) => e.includes('needs an env var name')).length, 2);
	assert.match(validateManifest(hyphened({}, { gh: { 'session-token': 'session-token' } })).join(), /maps to "session-token", not an env var name/);
	assert.equal(validateManifest(hyphened({ store: { kind: 'env', file: '.env' } })).filter((e) => e.includes('an env store needs')).length, 2);
	// op would take it for a flag
	assert.match(validateManifest(hyphened({ secrets: [{ id: 'a', keys: ['-x'], rotator: { kind: 'static' } }] })).join(), /key "-x"/);
});

test('import takes ids and keys, hyphens or not', () => {
	const { secrets } = resolveManifest({
		...hyphened({}),
		secrets: [
			{ id: 'session', keys: ['api-url', 'session-token'], rotator: { kind: 'static' } },
			{ id: 'login', keys: ['login', 'LOGIN_ID'], rotator: { kind: 'static' } },
		],
	});
	assert.deepEqual(splitIdsAndKeys(['session-token'], secrets), { ids: [], keys: ['session-token'] });
	assert.deepEqual(splitIdsAndKeys(['LOGIN_ID'], secrets), { ids: [], keys: ['LOGIN_ID'] });
	assert.deepEqual(splitIdsAndKeys(['session'], secrets), { ids: ['session'], keys: ['api-url', 'session-token'] });
	assert.deepEqual(splitIdsAndKeys(['login'], secrets), { ids: ['login'], keys: ['login', 'LOGIN_ID'] });
	assert.throws(() => splitIdsAndKeys(['NOPE'], secrets), /key\(s\) not in the manifest: NOPE/);
	assert.throws(() => splitIdsAndKeys(['no-pe'], secrets), /unknown secret id/);
});
