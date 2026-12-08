'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { EventEmitter } = require('node:events');
const source = fs.readFileSync(path.join(__dirname, '../remoraTerminalBridge.js'), 'utf8');
const actor = 'user//fixture', groupId = 'mesh//QUJD';

// All external effects stay in memory; no subprocess, filesystem write, DB or network is used.
function fixture(options = {}) {
    const audits = [], spawns = [], installers = [], removed = [], files = options.sharedFiles || new Map(options.files || []), scratchRemoved = [], killed = [];
    const mtimes = options.mtimes || new Map();
    const now = () => options.clock?.now ?? Date.now();
    const fileTime = () => options.fileClock?.now ?? now();
    const secret = Buffer.from('synthetic password');
    let reads = 0;
    const user = { _id: actor, siteadmin: 0, domain: '' };
    const metadata = options.metadata === undefined ? { blob: 'Zml4dHVyZQ==', username: 'EXAMPLE\\fixture' } : options.metadata;
    const fakeFs = {
        readFileSync(file) {
            if (file.endsWith('remora-remoteinstall-settings.json')) { if (files.has(file)) return files.get(file); if (options.settings) return JSON.stringify(options.settings); throw Object.assign(new Error('Not found'), { code: 'ENOENT' }); }
            if (file.endsWith('lifecycle.ps1')) return fs.readFileSync(file, 'utf8');
            if (file.includes('remora-ri-operations')) {
                if (options.operationReadError || (options.lockReadError && file.endsWith('.lock'))) throw Object.assign(new Error('Read unavailable'), { code: 'EACCES' });
                if (!files.has(file)) throw Object.assign(new Error('Not found'), { code: 'ENOENT' });
                return files.get(file);
            }
            reads++; if (!metadata) throw new Error('Not configured'); return JSON.stringify(metadata);
        },
        writeFileSync(file, content, writeOptions) {
            if (file.endsWith('remora-remoteinstall.json') && options.encodingProbe) { files.set(file, content); return; }
            if (file.includes('remora-remoteinstall-settings.json')) { if (writeOptions.flag === 'wx' && files.has(file)) throw Object.assign(new Error('Exists'), { code: 'EEXIST' }); files.set(file, content); mtimes.set(file, fileTime()); return; }
            if (!file.includes('remora-ri-operations')) throw new Error('Unexpected credential write');
            if (writeOptions.flag === 'wx' && files.has(file)) throw Object.assign(new Error('Exists'), { code: 'EEXIST' }); files.set(file, content); mtimes.set(file, fileTime());
        },
        readdirSync(directory) { return [...files.keys()].filter(file => path.dirname(file) === directory).map(file => path.basename(file)); },
        lstatSync(file) { if (!files.has(file)) throw Object.assign(new Error('Not found'), { code: 'ENOENT' }); return { mtimeMs: mtimes.get(file) ?? fileTime(), isFile: () => true }; },
        mkdirSync() {}, createWriteStream() { return new EventEmitter(); },
        mkdtempSync(prefix) { return prefix + 'fixture'; }, chmodSync() {},
        rmSync(file) { if (options.scratchCleanupFailure) throw new Error('private cleanup failure'); scratchRemoved.push(file); },
        unlinkSync(file) { if (options.unlinkFailure && file.endsWith('.exe')) throw new Error('fixture cleanup failure'); removed.push(file); files.delete(file); mtimes.delete(file); },
        renameSync(from, to) { files.set(to, files.get(from)); files.delete(from); if (mtimes.has(from)) mtimes.set(to, mtimes.get(from)); mtimes.delete(from); },
    };
    const fakeRequire = name => {
        if (name === 'fs') return fakeFs;
        if (name === 'child_process') return { spawn(executable, args, settings) {
            spawns.push({ executable, args, settings });
            if (options.encodingProbe) {
                // Preserve the real launcher's initialization; replace only the DPAPI job body.
                const script = Buffer.from(args.at(-1), 'base64').toString('utf16le');
                const jobStart = script.indexOf("$ErrorActionPreference='Stop'");
                assert.ok(jobStart >= 0);
                const harmless = script.slice(0, jobStart) + "$value=[Console]::In.ReadLine(); [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($value))";
                return require('node:child_process').spawn(executable, [...args.slice(0, -1), Buffer.from(harmless, 'utf16le').toString('base64')], settings);
            }
            const child = new EventEmitter();
            child.stdout = new EventEmitter(); child.stderr = new EventEmitter();
            child.pid = 12345;
            child.stdin = { on() {}, write(body) { spawns.at(-1).stdin = JSON.parse(body); }, end(body) { if (body) spawns.at(-1).stdin = JSON.parse(body); } };
            child.kill = () => {};
            if (!options.hold) queueMicrotask(() => { child.stdout.emit('data', Buffer.from(options.diagnosticMarker || ('ri-result:' + (options.outcome || (options.installError ? 'install_failed' : 'installer_completed'))))); child.emit('close', 0); });
            child.release = outcome => { child.stdout.emit('data', Buffer.from('ri-result:' + outcome)); child.emit('close', 0); };
            spawns.at(-1).child = child;
            return child;
        } };
        if (name === 'crypto' || name === 'path' || name === 'os') return require('node:' + name);
        if (name === './remote-install/linux-vault.cjs' && options.linux) return { read: () => metadata, open: () => secret };
        throw new Error('Unexpected fixture dependency: ' + name);
    };
    fakeRequire.resolve = () => { throw new Error('No authenticator is available in this fixture'); };
    const module = { exports: {} };
    vm.runInNewContext(source, { module, require: fakeRequire, Buffer, Date: class extends Date { static now() { return now(); } }, process: { platform: options.linux ? 'linux' : 'win32', env: {}, kill(pid) { killed.push(pid); } }, __dirname: path.join(__dirname, '..'), setTimeout: (fn, ms) => { if (options.timeout && ms === 180000) { queueMicrotask(fn); return null; } return setTimeout(fn, ms); }, clearTimeout, console: { log() {} } });
    const flags = options.flags ?? { canRemoteInstall: true };
    const meshServer = {
        multiServer: options.cluster ? {} : null,
        GetConnectivityState(id) { return options.connected && options.connected[id] ? { connectivity: 1 } : null; },
        datapath: path.join(path.parse(process.cwd()).root, 'fictional-fixture'),
        db: {
            Get(_id, cb) { if (_id.startsWith('node/')) return cb(options.nodeReadError ? new Error('Read unavailable') : null, (options.nodes || []).filter(node => node._id === _id)); cb(options.policyError ? new Error('Policy unavailable') : null, [{ grants: { [actor]: flags }, roleDefaults: options.roleDefaults || {} }]); },
            GetAllType(_type, cb) { cb(options.scanError ? new Error('Scan unavailable') : null, options.nodes ?? []); },
        },
        webserver: {
            meshes: { [groupId]: { name: 'Fixture group', mtype: 2 }, 'mesh//hidden': { name: 'Hidden fixture group' }, 'mesh//admitted-other': { name: 'Other fixture group', mtype: 2 } },
            wsagents: options.connected || {},
            GetNodeWithRights(_domain, _user, id, cb) { const node = (options.nodes || []).find(node => node._id === id); cb(node, options.nodeRights ?? 32768, options.nodeVisible !== false); },
            GetMeshRights(_user, id) { return id === groupId ? (options.rights ?? 1) : id === 'mesh//admitted-other' ? (options.otherRights ?? 0) : 0; },
            agentCertificateHashHex: 'aabbcc', getWebServerName: () => 'example.invalid',
        },
        config: { domains: { '': { id: '' } } }, args: { port: 443 },
        meshAgentBinaries: { 4: { path: 'fixture-agent.exe' } },
        exeHandler: { streamExeWithMeshPolicy(input) { installers.push(input); if (options.generatorError) throw new Error('Fixture generator failed'); input.destinationStream.emit('close'); } },
        DispatchEvent(_targets, _source, event) { audits.push(event); },
    };
    const plugin = module.exports.remoraTerminalBridge({ parent: meshServer });
    function request(command = {}, who = user) {
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => reject(new Error('No plugin response')), options.encodingProbe ? 20000 : 2000);
            try {
                plugin.serveraction({ pluginaction: 'remoteInstall.run', host: 'host.example.invalid', groupId, tag: 'fixture', ...command }, {
                    user: who, send(value) { clearTimeout(timer); resolve(JSON.parse(JSON.stringify(value))); },
                });
            } catch (error) { clearTimeout(timer); reject(error); }
        });
    }
    return { request, audits, spawns, installers, removed, files, scratchRemoved, killed, secret, reads: () => reads };
}

test('diagnostic requires permission and returns only bounded verification results', async () => {
    const options = { linux: true, metadata: { blob: 'Zml4dHVyZQ==', username: 'fixture@EXAMPLE.INVALID' }, diagnosticMarker: 'ri-diagnostic:mismatch:unknown_error:present:confirmed' };
    const denied = fixture({ ...options, flags: { canRemoteInstall: false } });
    assert.equal((await denied.request({ pluginaction: 'remoteInstall.diagnostic' })).error, 'permission_denied');
    assert.equal(denied.installers.length, 0);
    const deniedGroup = fixture({ ...options, rights: 0 });
    assert.equal((await deniedGroup.request({ pluginaction: 'remoteInstall.diagnostic' })).error, 'permission_denied');
    assert.equal(deniedGroup.installers.length, 0);
    const f = fixture(options);
    const result = await f.request({ pluginaction: 'remoteInstall.diagnostic' });
    assert.equal(result.result, 'ok');
    assert.deepEqual([result.hash, result.signature, result.signer, result.cleanup], ['mismatch', 'unknown_error', 'present', 'confirmed']);
    assert.equal(f.spawns.length, 1);
    assert.equal(f.spawns[0].stdin.mode, 'diagnostic');
    assert.equal(JSON.stringify(result).includes('fixture@'), false);
    assert.equal(f.audits.at(-1).status, 'success');
    const failedCleanup = fixture({ ...options, unlinkFailure: true });
    assert.equal((await failedCleanup.request({ pluginaction: 'remoteInstall.diagnostic' })).error, 'diagnostic_inconclusive');
    assert.equal(failedCleanup.audits.at(-1).status, 'unknown');
    const malformed = fixture({ ...options, diagnosticMarker: 'ri-diagnostic:match:valid:present:confirmed PRIVATE' });
    assert.equal((await malformed.request({ pluginaction: 'remoteInstall.diagnostic' })).error, 'diagnostic_inconclusive');
    const windows = fixture({ diagnosticMarker: 'ri-diagnostic:match:valid:present:confirmed' });
    assert.equal((await windows.request({ pluginaction: 'remoteInstall.diagnostic' })).result, 'ok');
    assert.equal(windows.spawns.length, 1);
});

test('diagnostic rate limit refuses generation before launching another job', async () => {
    const f = fixture({ linux: true, metadata: { blob: 'Zml4dHVyZQ==', username: 'fixture@EXAMPLE.INVALID' }, diagnosticMarker: 'ri-diagnostic:match:valid:present:confirmed' });
    for (let i = 0; i < 30; i++) assert.equal((await f.request({ pluginaction: 'remoteInstall.diagnostic' })).result, 'ok');
    assert.equal((await f.request({ pluginaction: 'remoteInstall.diagnostic' })).error, 'rate_limited');
    assert.equal(f.installers.length, 30);
    assert.equal(f.spawns.length, 30);
});

test('an authorized operator without TOTP can install, with audit and cleanup', async () => {
    const f = fixture(); const result = await f.request({ installFlags: 2 });
    assert.equal(result.result, 'ok'); assert.equal(result.ok, true);
    assert.equal(result.host, 'host.example.invalid'); assert.equal(result.group, groupId); assert.equal(result.tag, 'fixture');
    assert.equal(f.installers.length, 1); assert.match(f.installers[0].msh, /InstallFlags=2/);
    assert.equal(f.spawns.length, 1); assert.equal(f.spawns[0].settings.windowsHide, true);
    assert.equal(f.removed.filter(file => file.endsWith('.exe')).length, 1); assert.equal(f.audits.at(-1).status, 'success');
    assert.equal(JSON.stringify(result).includes('Zml4dHVyZQ=='), false);
});

test('group operator access permits installation but view-only access does not', async () => {
    const operator = fixture({ rights: 0x08 });
    assert.equal((await operator.request()).result, 'ok');
    assert.equal(operator.spawns.length, 1);
    const viewer = fixture({ rights: 0x108 });
    assert.equal((await viewer.request()).error, 'permission_denied');
    assert.equal(viewer.spawns.length, 0);
});

test('role defaults alone never grant Remote Install without an explicit user grant', async () => {
    const f = fixture({ flags: {}, rights: 8, roleDefaults: { viewer: { canRemoteInstall: true } } });
    assert.equal((await f.request()).error, 'permission_denied');
    assert.equal(f.spawns.length, 0);
});

for (const [label, options, command, error] of [
    ['missing grant', { flags: {} }, {}, 'permission_denied'],
    ['explicit deny', { flags: { canRemoteInstall: false } }, {}, 'permission_denied'],
    ['policy unavailable', { policyError: true }, {}, 'permission_denied'],
    ['no group rights', { rights: 0 }, {}, 'permission_denied'],
    ['unrecognized group', {}, { groupId: 'mesh//other' }, 'permission_denied'],
    ['host injection', {}, { host: "host';exit" }, 'invalid_host'],
    ['group injection', {}, { groupId: 'mesh//group;exit' }, 'invalid_group'],
    ['missing credential', { metadata: null }, {}, 'not_configured'],
    ['invalid sealed credential', { metadata: { blob: 'bad;blob', username: 'EXAMPLE\\fixture' } }, {}, 'not_configured'],
    ['failed duplicate scan', { scanError: true }, {}, 'dup_check_failed'],
    ['existing visible agent', { nodes: [{ type: 'node', name: 'host', meshid: groupId }] }, {}, 'agent_exists'],
]) {
    test('direct run refuses ' + label + ' before any push', async () => {
        const f = fixture(options); const result = await f.request(command);
        assert.equal(result.error, error); assert.equal(f.spawns.length, 0); assert.equal(f.installers.length, 0);
        if (error === 'permission_denied' || error === 'invalid_host' || error === 'invalid_group') assert.equal(f.reads(), 0);
        if (error === 'agent_exists') { assert.equal(result.existingGroup, undefined); assert.equal(f.audits.at(-1).status, 'error'); }
    });
}

test('an unauthenticated direct run is rejected', async () => {
    const f = fixture(); assert.equal((await f.request({}, null)).error, 'auth_required'); assert.equal(f.spawns.length, 0);
});
test('the per-actor push limit still refuses the twenty-first request', async () => {
    const f = fixture();
    for (let count = 0; count < 20; count++) assert.equal((await f.request()).result, 'ok');
    assert.equal((await f.request()).error, 'rate_limited'); assert.equal(f.spawns.length, 20);
    assert.equal(f.audits.at(-1).status, 'denied');
});
test('installer and remote failures retain failure audit and cleanup', async () => {
    const generation = fixture({ generatorError: true });
    assert.equal((await generation.request()).error, 'installer_gen_failed'); assert.equal(generation.spawns.length, 0);
    const push = fixture({ installError: true });
    assert.equal((await push.request()).error, 'install_failed'); assert.equal(push.removed.filter(file => file.endsWith('.exe')).length, 1); assert.equal(push.audits.at(-1).status, 'error');
});
test('install permission does not grant Push Account administration', async () => {
    const f = fixture();
    for (const action of ['setAccount', 'testAccount', 'accountStatus', 'setSettings']) assert.equal((await f.request({ pluginaction: 'remoteInstall.' + action })).error, 'forbidden');
    assert.equal(f.reads(), 0); assert.equal(f.spawns.length, 0);
});
test('retired terminal modes are disabled independently of Remote Install', async () => {
    const f = fixture({ flags: { canUseSystemTerminal: true } });
    for (const context of ['operator', 'system']) {
        assert.equal((await f.request({ pluginaction: 'open', nodeId: 'node//fixture', shell: 'cmd', context })).error, 'terminal_mode_disabled');
    }
});

for (const mode of ['reinstall', 'remove']) {
    test(mode + ' requires both grants and exact target confirmation', async () => {
        for (const options of [{ flags: {} }, { rights: 0 }]) {
            const f = fixture(options);
            assert.equal((await f.request({ mode, confirmedHost: 'host.example.invalid' })).error, 'permission_denied');
            assert.equal(f.spawns.length, 0);
        }
        const f = fixture();
        assert.equal((await f.request({ mode })).error, 'confirmation_required');
        assert.equal((await f.request({ mode, confirmedHost: 'other.example.invalid' })).error, 'confirmation_required');
        assert.equal(f.spawns.length, 0);
    });
    test(mode + ' can explicitly act on a previous-server host while preserving records', async () => {
        const f = fixture({ nodes: [{ type: 'node', name: 'host', meshid: 'mesh//hidden' }], outcome: mode === 'remove' ? 'removed' : 'installer_completed' });
        const result = await f.request({ mode, confirmedHost: 'host.example.invalid' });
        assert.equal(result.ok, true); assert.equal(result.mode, mode);
        assert.equal(f.spawns.length, 1); assert.equal(f.audits.at(-1).mode, mode);
        assert.equal(result.existingGroup, undefined);
    });
}

test('an unknown outcome persists, blocks another run and can be read without another push', async () => {
    const f = fixture({ outcome: 'outcome_unknown' });
    const first = await f.request({ mode: 'remove', confirmedHost: 'host.example.invalid' });
    assert.equal(first.error, 'outcome_unknown');
    assert.equal((await f.request()).error, 'target_busy_or_unknown');
    const state = await f.request({ pluginaction: 'remoteInstall.status' });
    assert.equal(state.state, 'unknown'); assert.equal(state.operationId, first.operationId);
    assert.equal(f.spawns.length, 1); assert.equal(f.audits.at(-1).status, 'unknown');
    assert.equal((await f.request({ pluginaction: 'remoteInstall.status', groupId: 'mesh//hidden' })).error, 'permission_denied');
});

test('record discovery returns all authorized same-domain matches without hidden nodes', async () => {
    const nodes = ['one', 'two'].map(id => ({ type: 'node', _id: 'node//' + id, name: 'host', meshid: groupId }));
    nodes.push({ type: 'node', _id: 'node/foreign/other', name: 'host', meshid: groupId });
    const f = fixture({ nodes });
    const result = await f.request({ pluginaction: 'remoteInstall.reachability' });
    assert.equal(result.recordRemovalVersion, 1);
    assert.deepEqual(result.recordCandidates.map(node => node.nodeId), ['node//one', 'node//two']);
    for (const denied of [{ nodeRights: 1 }, { nodeVisible: false }]) {
        const limited = fixture({ nodes, ...denied });
        assert.deepEqual((await limited.request({ pluginaction: 'remoteInstall.reachability' })).recordCandidates, []);
        assert.equal((await limited.request({ mode: 'remove', confirmedHost: 'host.example.invalid' })).ok, true);
    }
});

test('selected record requires exact identity, host match and native uninstall rights before Remove', async () => {
    const node = { type: 'node', _id: 'node//one', name: 'host', meshid: groupId };
    for (const overrides of [{ nodeRights: 1 }, { nodeVisible: false }, { nodes: [{ ...node, name: 'other' }] }, { nodes: [] }]) {
        const f = fixture({ nodes: [node], ...overrides });
        assert.equal((await f.request({ mode: 'remove', confirmedHost: 'host.example.invalid', removeNodeId: node._id })).error, 'record_removal_denied');
        assert.equal(f.spawns.length, 0);
    }
    const f = fixture({ nodes: [node] });
    assert.equal((await f.request({ mode: 'reinstall', confirmedHost: 'host.example.invalid', removeNodeId: node._id })).error, 'invalid_input');
});

test('only confirmed Remove offers the original actor an unchanged offline selected record', async () => {
    const node = { type: 'node', _id: 'node//one', name: 'host', meshid: groupId };
    for (const outcome of ['removed', 'installer_completed', 'outcome_unknown', 'removal_unconfirmed']) {
        const options = { nodes: [{ ...node }], outcome };
        const f = fixture(options);
        const result = await f.request({ mode: 'remove', confirmedHost: 'host.example.invalid', removeNodeId: node._id });
        const state = await f.request({ pluginaction: 'remoteInstall.status' });
        if (outcome !== 'removed') { assert.equal(state.recordRemoval, undefined); continue; }
        assert.equal(result.outcome, 'removed');
        assert.deepEqual(state.recordRemoval, { nodeId: node._id, name: 'host', state: 'ready' });
        options.nodeRights = 1;
        assert.equal((await f.request({ pluginaction: 'remoteInstall.status' })).recordRemoval.state, 'blocked');
        options.nodeRights = 32768; options.nodes[0].meshid = 'mesh//changed';
        assert.equal((await f.request({ pluginaction: 'remoteInstall.status' })).recordRemoval.state, 'blocked');
        options.nodes[0].meshid = groupId;
        options.nodeReadError = true;
        assert.equal((await f.request({ pluginaction: 'remoteInstall.status' })).recordRemoval.state, 'blocked');
        options.nodeReadError = false;
        assert.equal((await f.request({ pluginaction: 'remoteInstall.status' }, { _id: 'user//other', siteadmin: 0xFFFFFFFF })).recordRemoval, undefined);
        options.nodes.length = 0;
        assert.equal((await f.request({ pluginaction: 'remoteInstall.status' })).recordRemoval.state, 'absent');
        assert.equal(f.spawns.length, 1);
    }
    const connected = fixture({ nodes: [node], outcome: 'removed', connected: { [node._id]: {} } });
    await connected.request({ mode: 'remove', confirmedHost: 'host.example.invalid', removeNodeId: node._id });
    assert.equal((await connected.request({ pluginaction: 'remoteInstall.status' })).recordRemoval.state, 'blocked');
    const cluster = fixture({ nodes: [node], outcome: 'removed', cluster: true });
    assert.equal((await cluster.request({ pluginaction: 'remoteInstall.reachability' })).recordRemovalVersion, undefined);
    await cluster.request({ mode: 'remove', confirmedHost: 'host.example.invalid', removeNodeId: node._id });
    assert.equal((await cluster.request({ pluginaction: 'remoteInstall.status' })).recordRemoval.state, 'blocked');
});

test('confirmed removal and uncertain cleanup remain distinct in replies, replay, status and audit', async () => {
    for (const options of [
        { diagnosticMarker: 'ri-result:removed\nri-cleanup:unknown' },
        { diagnosticMarker: 'ri-result:removed\nri-cleanup:confirmed', unlinkFailure: true },
        { diagnosticMarker: 'ri-result:removed\nri-cleanup:confirmed', linux: true, scratchCleanupFailure: true },
        { diagnosticMarker: 'ri-result:removed\nri-cleanup:confirmed' },
    ]) {
        const f = fixture(options), operationId = 'c'.repeat(32);
        const command = { mode: 'remove', confirmedHost: 'host.example.invalid', operationId };
        const result = await f.request(command);
        const expected = options.unlinkFailure || options.scratchCleanupFailure || options.diagnosticMarker.endsWith('unknown') ? 'unknown' : 'confirmed';
        assert.equal(result.ok, true); assert.equal(result.outcome, 'removed'); assert.equal(result.cleanup, expected);
        const status = await f.request({ pluginaction: 'remoteInstall.status' });
        assert.equal(status.state, 'completed'); assert.equal(status.outcome, 'removed'); assert.equal(status.cleanup, expected);
        assert.equal((await f.request(command)).cleanup, expected);
        assert.equal(f.audits.at(-1).cleanup, expected);
        assert.equal(f.spawns.length, 1);
    }
});

test('concurrent runs cannot share a target and completion is replayed for the same intent', async () => {
    const f = fixture({ hold: true }), operationId = 'a'.repeat(32);
    const pending = f.request({ operationId });
    assert.equal(f.spawns.length, 1);
    assert.equal((await f.request()).error, 'target_busy_or_unknown');
    assert.equal((await f.request({ pluginaction: 'remoteInstall.status' })).state, 'running');
    f.spawns[0].child.release('installer_completed');
    assert.equal((await pending).ok, true);
    assert.equal((await f.request({ operationId })).ok, true);
    assert.equal(f.spawns.length, 1);
    assert.equal((await f.request({ operationId, mode: 'remove', confirmedHost: 'host.example.invalid' })).error, 'invalid_input');
});

test('preflight distinguishes missing operator grant from unavailable group access', async () => {
    const request = { pluginaction: 'remoteInstall.preflight' };
    assert.equal((await fixture({ flags: {} }).request(request)).error, 'install_permission_unconfirmed');
    assert.equal((await fixture({ rights: 0 }).request(request)).error, 'group_permission_unconfirmed');
});

for (const action of ['status', 'reachability', 'run', 'diagnostic']) {
    test(action + ' reports operator and group authorization failures with the legacy error code', async () => {
        const command = { pluginaction: 'remoteInstall.' + action };
        for (const [options, permissionReason] of [
            [{ flags: {} }, 'install_permission_unconfirmed'],
            [{ policyError: true }, 'install_permission_unconfirmed'],
            [{ rights: 0 }, 'group_permission_unconfirmed'],
        ]) {
            const f = fixture(options);
            const reply = await f.request(command);
            assert.equal(reply.error, 'permission_denied');
            assert.equal(reply.permissionReason, permissionReason);
            assert.equal(f.reads(), 0);
            assert.equal(f.spawns.length, 0);
            assert.equal(f.files.size, 0);
        }
    });
}

test('a different group sees no operation history and can reinstall only after the previous run settles', async (t) => {
    const original = fixture({ hold: true });
    const destination = fixture({ hold: true, rights: 0, otherRights: 1, sharedFiles: original.files });
    t.after(() => {
        for (const { child } of [...original.spawns, ...destination.spawns]) child.release('outcome_unknown');
    });
    const other = { groupId: 'mesh//admitted-other' };
    const status = (f, command) => f.request({ pluginaction: 'remoteInstall.status', ...command });
    const preflight = (f, command) => f.request({ pluginaction: 'remoteInstall.preflight', ...command });
    const reinstall = { ...other, mode: 'reinstall', confirmedHost: 'host.example.invalid' };
    const absent = await status(destination, other);
    const admitted = await preflight(destination, other);
    assert.equal(absent.error, 'operation_status_unavailable');
    assert.equal(admitted.result, 'ok');

    const first = original.request();
    assert.equal((await status(original)).state, 'running');
    assert.equal((await preflight(original)).error, 'operation_in_progress');
    assert.deepEqual(await status(destination, other), absent);
    assert.equal((await preflight(destination, other)).error, 'target_busy_or_unknown');
    assert.equal((await destination.request(reinstall)).error, 'target_busy_or_unknown');

    original.spawns[0].child.release('installer_completed');
    const completed = await first;
    assert.equal(completed.outcome, 'installer_completed');
    assert.equal((await status(original)).operationId, completed.operationId);
    const exact = { operationId: completed.operationId };
    const exactStatus = await status(original, exact);
    assert.equal(exactStatus.operationId, completed.operationId);
    assert.equal(exactStatus.state, 'completed');
    const before = [...original.files];
    assert.deepEqual(await status(original, { operationId: 'aa'.repeat(16) }), absent);
    assert.deepEqual(await status(destination, { ...other, ...exact }), absent);
    assert.deepEqual(await status(destination, other), absent);
    assert.deepEqual(await preflight(destination, other), admitted);
    assert.deepEqual([...original.files], before);
    assert.equal(destination.spawns.length, 0);

    assert.equal((await destination.request({ ...reinstall, operationId: completed.operationId })).error, 'target_busy_or_unknown');
    const second = destination.request(reinstall);
    assert.equal(destination.spawns.length, 1);
    destination.spawns[0].child.release('outcome_unknown');
    assert.equal((await second).error, 'outcome_unknown');
    assert.equal((await status(destination, other)).state, 'unknown');
    assert.deepEqual(await status(destination, { ...other, ...exact }), absent);
    assert.equal((await preflight(destination, other)).error, 'outcome_unknown');
    assert.deepEqual(await status(original), absent);
    assert.equal((await preflight(original)).error, 'target_busy_or_unknown');
    assert.equal((await original.request()).error, 'target_busy_or_unknown');
    assert.equal(original.spawns.length, 1);
});

test('duplicate advisory omits hidden nodes without masking visible matches or allowing a duplicate push', async () => {
    const hidden = { type: 'node', _id: 'node//hidden', name: 'host', meshid: 'mesh//hidden' };
    const visible = { type: 'node', _id: 'node//visible', name: 'host', meshid: groupId };
    const f = fixture({ nodes: [hidden] });
    const empty = fixture();
    for (const action of ['preflight', 'reachability']) {
        const command = { pluginaction: 'remoteInstall.' + action };
        assert.deepEqual(await f.request(command), await empty.request(command));
        const expected = await fixture({ nodes: [visible] }).request(command);
        assert.equal(expected.existing, true);
        for (const nodes of [[hidden, visible], [visible, hidden]]) {
            assert.deepEqual(await fixture({ nodes }).request(command), expected);
        }
    }
    assert.equal(f.files.size, 0);

    const operationId = 'c'.repeat(32);
    const control = fixture({ scanError: true });
    assert.deepEqual(await f.request({ operationId }), await control.request({ operationId }));
    assert.deepEqual(structuredClone(f.audits), structuredClone(control.audits));
    assert.equal(f.installers.length, 0);
    assert.equal((await f.request({ operationId })).error, 'dup_check_failed');
    assert.equal((await f.request({ pluginaction: 'remoteInstall.status' })).outcome, 'dup_check_failed');
});

test('endpoint reuse and endpoint lock failures produce the same neutral result', async () => {
    const operationId = 'c'.repeat(32);
    const busy = fixture({ outcome: 'target_busy_or_unknown' });
    const reused = fixture({ outcome: 'operation_already_seen' });
    const expected = await busy.request({ operationId });
    assert.equal(expected.error, 'target_busy_or_unknown');
    assert.deepEqual(await reused.request({ operationId }), expected);
    const status = { pluginaction: 'remoteInstall.status' };
    assert.deepEqual(await reused.request(status), await busy.request(status));
    assert.deepEqual(structuredClone(reused.audits), structuredClone(busy.audits));
});

test('preflight distinguishes missing history from corruption, ambiguous history and unreadable storage', async () => {
    const directory = path.join(path.parse(process.cwd()).root, 'fictional-fixture', 'remora-ri-operations');
    const operationFile = host => path.join(directory, require('node:crypto').createHash('sha256').update(host).digest('hex') + '.json');
    const canonical = operationFile('host.example.invalid'), alias = operationFile('host');
    const saved = (state, group = groupId) => JSON.stringify({ state, operationId: 'e'.repeat(32), actor, groupId: group, mode: 'remove', outcome: state === 'completed' ? 'removed' : null });
    for (const [options, error] of [
        [{}, undefined],
        [{ files: [[canonical, '{ broken']] }, 'operation_status_unavailable'],
        [{ files: [[canonical, saved('invalid')]] }, 'operation_status_unavailable'],
        [{ files: [[canonical, saved('completed')], [alias, saved('unknown')]] }, 'operation_status_unavailable'],
        [{ files: [[canonical, saved('completed', 'mesh//hidden')], [alias, saved('unknown')]] }, 'outcome_unknown'],
        [{ files: [[canonical, saved('unknown', 'mesh//hidden')], [alias, saved('completed', 'mesh//hidden')]] }, 'target_busy_or_unknown'],
        [{ files: [[canonical + '.lock', 'fixture']] }, 'target_busy_or_unknown'],
        [{ operationReadError: true }, 'operation_status_unavailable'],
        [{ scanError: true }, 'dup_check_failed'],
    ]) {
        const f = fixture(options);
        const result = await f.request({ pluginaction: 'remoteInstall.preflight' });
        assert.equal(result.error, error);
        assert.equal(result.result, error ? 'error' : 'ok');
        assert.equal(f.spawns.length, 0);
        assert.equal(f.installers.length, 0);
    }
});

test('unrecognized or absent remote markers mean unknown, never ordinary installation failure', async () => {
    for (const outcome of ['garbled', '']) {
        const f = fixture({ outcome: outcome || 'unrecognized' });
        assert.equal((await f.request()).error, 'outcome_unknown');
        assert.equal((await f.request()).error, 'target_busy_or_unknown');
    }
});

test('Linux jobs pass secrets only through stdin and clean their private Kerberos directory', async () => {
    const f = fixture({ linux: true });
    assert.equal((await f.request()).ok, true);
    const job = f.spawns[0];
    assert.equal(job.executable, '/usr/bin/ruby');
    assert.equal(job.settings.detached, true);
    assert.equal(job.stdin.password, 'synthetic password');
    assert.equal(JSON.stringify(job.args).includes('synthetic password'), false);
    assert.equal(JSON.stringify(job.settings).includes('synthetic password'), false);
    assert.deepEqual(f.scratchRemoved, [job.stdin.cacheDirectory]);
    assert.equal(f.secret.every(byte => byte === 0), true);
});

test('Linux timeout kills the whole process group, clears tickets and retains unknown state', async () => {
    const f = fixture({ linux: true, hold: true, timeout: true });
    assert.equal((await f.request()).error, 'outcome_unknown');
    assert.deepEqual(f.killed, [-12345]);
    assert.equal(f.scratchRemoved.length, 1);
    assert.equal(f.secret.every(byte => byte === 0), true);
    assert.equal((await f.request()).error, 'target_busy_or_unknown');
});

test('Windows push keeps the command line bounded with maximum metadata and transports lifecycle by stdin', async () => {
    const f = fixture({ metadata: { blob: 'A'.repeat(8192), username: 'a'.repeat(256) } });
    assert.equal((await f.request({ host: 'a'.repeat(255) })).ok, true);
    const push = f.spawns[0];
    assert.ok(push.args.join(' ').length < 10000);
    assert.equal(push.stdin.blob.length, 8192);
    assert.equal(push.stdin.password, undefined);
    assert.match(push.stdin.script, /param\(/);
    assert.match(push.stdin.installerSha256, /^[a-f0-9]{64}$/);
});

test('Windows PowerShell preserves Unicode stdin through the real launcher without DPAPI or network', { skip: process.platform !== 'win32' }, async () => {
    const f = fixture({ encodingProbe: true });
    const synthetic = 'Синтетический пароль — C:\\данные\\агент.exe 漢字';
    const result = await f.request({ pluginaction: 'remoteInstall.setAccount', username: 'EXAMPLE\\fixture', password: synthetic }, { _id: actor, siteadmin: 0xFFFFFFFF });
    assert.equal(result.configured, true);
    const credential = [...f.files.entries()].find(([file]) => file.endsWith('remora-remoteinstall.json'));
    assert.ok(credential);
    assert.equal(Buffer.from(JSON.parse(credential[1]).blob, 'base64').toString('utf8'), synthetic);
    assert.equal(f.spawns.length, 1);
});


test('DNS settings persist independently of credentials, enforce super-admin and validate domains', async () => {
    const f = fixture(), admin = { _id: actor, siteadmin: 0xFFFFFFFF };
    assert.equal((await f.request({ pluginaction: 'remoteInstall.setSettings', defaultDomain: 'example.invalid' })).error, 'forbidden');
    for (const value of ['https://example.invalid', '.example.invalid', 'a..invalid', '-bad.invalid', 'bad-.invalid', '1.2.3.4', 'x'.repeat(64) + '.invalid', null]) {
        assert.equal((await f.request({ pluginaction: 'remoteInstall.setSettings', defaultDomain: value }, admin)).error, 'invalid_domain');
    }
    assert.equal((await f.request({ pluginaction: 'remoteInstall.setSettings', defaultDomain: 'EXAMPLE.INVALID' }, admin)).defaultDomain, 'example.invalid');
    const status = await f.request({ pluginaction: 'remoteInstall.accountStatus' }, admin);
    assert.equal(status.defaultDomain, 'example.invalid');
    assert.equal(status.configured, true);
    assert.equal(status.username, 'EXAMPLE\\fixture');
    assert.equal(f.spawns.length, 0);
    assert.equal([...f.files.keys()].some(file => file.endsWith('remora-remoteinstall.json')), false);
    assert.equal((await f.request({ pluginaction: 'remoteInstall.setSettings', defaultDomain: '' }, admin)).defaultDomain, '');
});

test('short names, FQDNs and IPs use one target resolution for probe, lifecycle, lookup and status', async () => {
    for (const linux of [false, true]) {
        const f = fixture({ linux, settings: { defaultDomain: 'example.invalid' }, outcome: 'removed', nodes: [{ type: 'node', _id: 'node//one', meshid: groupId, name: 'host' }] });
        await f.request({ pluginaction: 'remoteInstall.reachability', host: 'host' });
        const probe = f.spawns.at(-1);
        if (linux) assert.equal(probe.stdin.host, 'host.example.invalid');
        else assert.match(Buffer.from(probe.args.at(-1), 'base64').toString('utf16le'), /ComputerName 'host.example.invalid'/);
        const result = await f.request({ host: 'HOST', mode: 'remove', confirmedHost: 'HOST', removeNodeId: 'node//one', operationId: 'd'.repeat(32) });
        assert.equal(result.host, 'host.example.invalid');
        assert.equal(f.spawns.at(-1).stdin.host, 'host.example.invalid');
        assert.equal((await f.request({ pluginaction: 'remoteInstall.status', host: 'host.example.invalid' })).recordRemoval.state, 'ready');
        assert.equal((await f.request({ pluginaction: 'remoteInstall.status', host: 'host' })).operationId, result.operationId);
        assert.equal((await f.request({ host: 'host.other.invalid', mode: 'remove', confirmedHost: 'host.other.invalid' })).host, 'host.other.invalid');
        if (linux) assert.equal((await f.request({ host: '192.0.2.1' })).error, 'kerberos_fqdn_required');
        else assert.equal((await f.request({ host: '192.0.2.1', mode: 'remove', confirmedHost: '192.0.2.1' })).host, '192.0.2.1');
    }
});

test('DNS changes and short or full-name aliases cannot bypass running or unknown operations', async () => {
    const admin = { _id: actor, siteadmin: 0xFFFFFFFF };
    for (const defaultDomain of ['', 'example.invalid']) {
        const f = fixture({ hold: true, settings: { defaultDomain } });
        const pending = f.request({ host: 'host' });
        assert.equal((await f.request({ host: 'host.example.invalid' })).error, 'target_busy_or_unknown');
        assert.equal((await f.request({ pluginaction: 'remoteInstall.setSettings', defaultDomain: defaultDomain ? '' : 'example.invalid' }, admin)).error, 'settings_busy');
        f.spawns[0].child.release('outcome_unknown');
        assert.equal((await pending).error, 'outcome_unknown');
        assert.equal((await f.request({ host: 'host.example.invalid' })).error, 'target_busy_or_unknown');
        assert.equal((await f.request({ pluginaction: 'remoteInstall.setSettings', defaultDomain: 'other.invalid' }, admin)).error, 'settings_busy');
        assert.equal(f.spawns.length, 1);
    }
});


test('legacy unknown aliases remain blocked and old completed records remain recoverable', async () => {
    const directory = path.join(path.parse(process.cwd()).root, 'fictional-fixture', 'remora-ri-operations');
    const operationFile = host => path.join(directory, require('node:crypto').createHash('sha256').update(host).digest('hex') + '.json');
    const record = { operationId: 'e'.repeat(32), actor, groupId, mode: 'remove', outcome: 'outcome_unknown', state: 'unknown' };
    const oldShort = fixture({ settings: { defaultDomain: 'example.invalid' }, files: [[operationFile('host'), JSON.stringify(record)]] });
    assert.equal((await oldShort.request({ host: 'host.example.invalid' })).error, 'target_busy_or_unknown');
    assert.equal((await oldShort.request({ pluginaction: 'remoteInstall.status', host: 'host.example.invalid' })).operationId, record.operationId);
    const oldFull = fixture({ files: [[operationFile('host.example.invalid'), JSON.stringify(record)]] });
    assert.equal((await oldFull.request({ host: 'host' })).error, 'legacy_target_unresolved');
    assert.equal((await oldFull.request({ pluginaction: 'remoteInstall.status', host: 'host.example.invalid' })).state, 'unknown');
    assert.equal((await oldFull.request({ host: 'other.example.invalid' })).ok, true);
    const completed = fixture({ settings: { defaultDomain: 'example.invalid' }, files: [[operationFile('host'), JSON.stringify({ ...record, state: 'completed', outcome: 'removed' })]] });
    assert.equal((await completed.request({ pluginaction: 'remoteInstall.status', host: 'host' })).outcome, 'removed');
    const admin = { _id: actor, siteadmin: 0xFFFFFFFF };
    assert.equal((await completed.request({ pluginaction: 'remoteInstall.setSettings', defaultDomain: 'other.invalid' }, admin)).defaultDomain, 'other.invalid');
    assert.equal((await completed.request({ host: 'host' })).host, 'host.other.invalid');
});

test('stale server intents and orphan sidecars stop blocking admission and DNS changes', async () => {
    const directory = path.join(path.parse(process.cwd()).root, 'fictional-fixture', 'remora-ri-operations');
    const operationFile = host => path.join(directory, require('node:crypto').createHash('sha256').update(host).digest('hex') + '.json');
    const canonical = operationFile('host.example.invalid'), alias = operationFile('host'), orphan = operationFile('other.example.invalid') + '.lock', completed = operationFile('done.example.invalid');
    const operationId = 'e'.repeat(32);
    const old = { operationId, actor, groupId, mode: 'remove', outcome: null, state: 'running' };
    const files = [[canonical, JSON.stringify(old)], [canonical + '.lock', operationId], [alias + '.lock', operationId], [orphan, 'a'.repeat(32)], [completed, JSON.stringify({ ...old, state: 'completed', outcome: 'removed' })]];
    const clock = { now: Date.now() }, hour = 3600000, mtimes = new Map(files.map(([file]) => [file, clock.now - hour]));
    const f = fixture({ files, clock, mtimes });
    const admin = { _id: actor, siteadmin: 0xFFFFFFFF };
    const changeDns = () => f.request({ pluginaction: 'remoteInstall.setSettings', defaultDomain: 'example.invalid' }, admin);
    const preflight = host => f.request({ pluginaction: 'remoteInstall.preflight', host });
    assert.equal((await preflight('host')).error, 'legacy_target_unresolved');
    assert.equal((await changeDns()).error, 'settings_busy');
    clock.now++;
    assert.equal((await f.request({ pluginaction: 'remoteInstall.status' })).error, 'operation_status_unavailable');
    assert.equal((await preflight('host')).preflightVersion, 1);
    assert.ok(f.files.has(canonical), 'read-only requests leave stale storage intact');
    assert.equal((await changeDns()).defaultDomain, 'example.invalid');
    assert.equal((await f.request({ pluginaction: 'remoteInstall.status', host: 'done' })).outcome, 'removed');
    for (const [file] of files) assert.equal(f.files.has(file), file === completed);
    assert.equal((await f.request({ host: 'other' })).ok, true);
    assert.equal(f.spawns.length, 1);
});

test('the newest linked lock protects aged history and the short alias until it expires', async () => {
    const directory = path.join(path.parse(process.cwd()).root, 'fictional-fixture', 'remora-ri-operations');
    const operationFile = host => path.join(directory, require('node:crypto').createHash('sha256').update(host).digest('hex') + '.json');
    const host = 'host.example.invalid', canonical = operationFile(host), alias = operationFile('host') + '.lock';
    const operationId = 'c'.repeat(32), freshLockTime = Date.now(), hour = 3600000;
    const clock = { now: freshLockTime - 1000 }, fileClock = { ...clock };
    const saved = JSON.stringify({ host, operationId, actor, groupId, mode: 'remove', outcome: 'outcome_unknown', state: 'unknown' });
    const files = [[canonical, saved], [alias, operationId]];
    const f = fixture({ files, clock, fileClock, mtimes: new Map([[canonical, clock.now - hour - 1], [alias, freshLockTime]]) });
    const admin = { _id: actor, siteadmin: 0xFFFFFFFF };
    assert.equal((await f.request({ pluginaction: 'remoteInstall.status' })).operationId, operationId);
    assert.equal((await f.request({ pluginaction: 'remoteInstall.setSettings', defaultDomain: 'other.invalid' }, admin)).error, 'settings_busy');
    fileClock.now = freshLockTime + hour;
    clock.now = fileClock.now + hour;
    assert.equal((await f.request({ host: 'host.other.invalid' })).error, 'target_busy_or_unknown');
    assert.equal(f.files.get(canonical), saved);
    assert.equal(f.files.get(alias), operationId);
    fileClock.now++;
    assert.equal((await f.request()).ok, true);
    assert.equal(f.files.has(alias), false);
    assert.notEqual((await f.request({ pluginaction: 'remoteInstall.status' })).operationId, operationId);
});

test('DNS changes preserve unexpected, unreadable and malformed operation locks', async () => {
    const directory = path.join(path.parse(process.cwd()).root, 'fictional-fixture', 'remora-ri-operations');
    const clock = { now: Date.now() }, admin = { _id: actor, siteadmin: 0xFFFFFFFF };
    const hostLock = require('node:crypto').createHash('sha256').update('host.example.invalid').digest('hex') + '.json.lock';
    for (const [name, owner, options, expected] of [
        ['unexpected.lock', 'a'.repeat(32), {}, 'settings_busy'],
        [hostLock, 'a'.repeat(32), { lockReadError: true }, 'settings_unavailable'],
        [hostLock, 'unrecognized', {}, 'settings_busy'],
        [hostLock, '', {}, 'settings_busy'],
    ]) {
        const file = path.join(directory, name);
        const f = fixture({ ...options, clock, files: [[file, owner]], mtimes: new Map([[file, clock.now - 3600001]]) });
        assert.equal((await f.request({ pluginaction: 'remoteInstall.setSettings', defaultDomain: 'other.invalid' }, admin)).error, expected);
        if (name === hostLock) assert.equal((await f.request()).error, 'target_busy_or_unknown');
        assert.equal(f.files.get(file), owner);
    }
});

test('a late callback after shared-datapath expiry cannot replace the next operation or release its locks', async (t) => {
    const clock = { now: Date.now() }, mtimes = new Map(), sharedFiles = new Map();
    const first = fixture({ hold: true, clock, mtimes, sharedFiles });
    const second = fixture({ hold: true, clock, mtimes, sharedFiles });
    t.after(() => [...first.spawns, ...second.spawns].forEach(({ child }) => child.release('outcome_unknown')));
    const preflight = { pluginaction: 'remoteInstall.preflight' };
    const status = { pluginaction: 'remoteInstall.status' };
    const operationId = 'a'.repeat(32);
    const oldResult = first.request({ operationId });
    clock.now += 3600001;
    assert.equal((await first.request(preflight)).error, 'operation_in_progress');
    assert.equal((await first.request({ ...preflight, host: 'host.other.invalid' })).error, 'target_busy_or_unknown');
    assert.equal((await second.request(preflight)).preflightVersion, 1);
    const newResult = second.request({ operationId });
    assert.equal(second.spawns.length, 1);
    first.spawns[0].child.release('installer_completed');
    assert.equal((await oldResult).error, 'outcome_unknown');
    assert.equal((await second.request(status)).state, 'running');
    assert.equal((await second.request(preflight)).error, 'operation_in_progress');
    assert.equal((await first.request({ host: 'host' })).error, 'target_busy_or_unknown');
    second.spawns[0].child.release('installer_completed');
    assert.equal((await newResult).operationId, operationId);
});


test('Push Account Test resolves the DNS domain on both transports and leaves existing settings locks intact', async () => {
    const admin = { _id: actor, siteadmin: 0xFFFFFFFF };
    for (const linux of [false, true]) {
        const f = fixture({ linux, settings: { defaultDomain: 'example.invalid' }, diagnosticMarker: linux ? 'winrm=True' : 'winrm-ok' });
        assert.equal((await f.request({ pluginaction: 'remoteInstall.testAccount', testHost: 'host' }, admin)).testResult, 'winrm-ok');
        const probe = f.spawns[0];
        if (linux) assert.equal(probe.stdin.host, 'host.example.invalid');
        else assert.match(Buffer.from(probe.args.at(-1), 'base64').toString('utf16le'), /ComputerName 'host.example.invalid'/);
    }
    const f = fixture();
    const lock = path.join(path.parse(process.cwd()).root, 'fictional-fixture', 'remora-remoteinstall-settings.json.lock');
    f.files.set(lock, 'other writer');
    assert.equal((await f.request({ pluginaction: 'remoteInstall.setSettings', defaultDomain: 'other.invalid' }, admin)).error, 'settings_unavailable');
    assert.equal((await f.request()).error, 'target_busy_or_unknown');
    assert.equal(f.files.get(lock), 'other writer');
    assert.equal(f.spawns.length, 0);
});
