'use strict';

const assert = require('node:assert/strict');
const {
    challengeFingerprint,
    collectionHealth,
    deferred,
    needsNotification,
    orderKey,
    publishHealth,
    summarize,
} = require('../build/lib/renewal-health');
const hour = 3600000;
const now = Date.UTC(2026, 9, 20);
const order = orderKey(['a.example', 'b.example'], false, 'settings');
const success = { result: 'valid' };
const failure = { result: 'failed', error: 'DNS timeout', retryable: true };

describe('renewal monitoring and retry policy', () => {
    it('backs off per order across restarts without extending the wait on skipped runs', () => {
        let previous;
        for (const hours of [1, 2, 4, 8, 16, 24, 24]) {
            const at = previous?.nextRetry || now;
            const failed = collectionHealth({ order, now: at, previous, result: failure });
            assert.equal(failed.nextRetry, at + hours * hour);
            assert.ok(deferred(failed, order, at + 1));
            assert.ok(!deferred(failed, order, failed.nextRetry));
            previous = collectionHealth({
                order,
                now: at + 1,
                previous: JSON.parse(JSON.stringify(failed)),
                result: { ...failure, deferred: true },
            });
            assert.equal(previous.nextRetry, failed.nextRetry);
            assert.equal(previous.failures, failed.failures);
        }
        const ok = collectionHealth({ order, now, previous, result: success });
        assert.equal(ok.nextRetry, 0);
        assert.equal(ok.failures, 0);
        assert.equal(ok.lastError, '');
    });

    it('does not delay a different order or a setup correction', () => {
        const failed = collectionHealth({ order, now, result: failure });
        assert.equal(order, orderKey(['B.example', 'a.example', 'b.example'], false, 'settings'));
        assert.ok(!deferred(failed, orderKey(['a.example', 'b.example'], true, 'settings'), now));
        assert.ok(!deferred(failed, orderKey(['x.example'], false, 'settings'), now));
        assert.equal(collectionHealth({ order, now, result: { result: 'failed', error: 'setup' } }).nextRetry, 0);
    });

    it('resets the delay on changed credentials, port, bind address, mode, provider or alias without storing secrets', () => {
        const config = {
            http01Active: true,
            http01Mode: 'auto',
            port: 80,
            bind: '::',
            dns01Active: true,
            dns01Alias: 'old.example',
            dns01Module: 'desec',
            dns01Otoken: 'private-token',
            acmeDnsCredentials: 'private-password',
        };
        const key = cfg => orderKey(['a.example'], false, challengeFingerprint(cfg, 'system-secret'));
        const original = key(config);
        const previous = collectionHealth({ order: original, now, result: failure });
        assert.ok(!/private-token|private-password|system-secret/.test(JSON.stringify(previous)));
        assert.equal(key(Object.fromEntries(Object.entries(config).reverse())), original);
        assert.equal(key({ ...config, collections: [] }), original);
        assert.notEqual(challengeFingerprint(config, 'another-secret'), challengeFingerprint(config, 'system-secret'));
        for (const [field, value] of Object.entries(config)) {
            const changed = key({ ...config, [field]: typeof value === 'boolean' ? !value : 'new' });
            assert.ok(!deferred(previous, changed, now), field);
            assert.equal(collectionHealth({ order: changed, now, previous, result: failure }).failures, 1);
        }
    });

    it('retries at the next midnight with a daily schedule, even if the previous run ended at 00:02', () => {
        const startedAt = new Date(2027, 0, 4, 0, 0, 5).getTime();
        const previous = { order, failures: 5 };
        const status = collectionHealth({ order, startedAt, now: startedAt + 120000, previous, result: failure });
        assert.equal(status.nextRetry, startedAt + 24 * hour);
        assert.ok(deferred(status, order, startedAt + 23 * hour));
        assert.ok(!deferred(status, order, new Date(2027, 0, 5).getTime()));
    });

    it('does not skip the next six-hour slot when the preceding order took several minutes', () => {
        const status = collectionHealth({
            order,
            startedAt: now,
            now: now + 5 * 60000,
            previous: { order, failures: 2 },
            result: failure,
        });
        assert.equal(status.nextRetry, now + 4 * hour);
        assert.ok(!deferred(status, order, now + 6 * hour));
    });

    it('caps the delay at the next local midnight across both Berlin clock changes', () => {
        const old = process.env.TZ;
        try {
            process.env.TZ = 'Europe/Berlin';
            for (const start of [new Date(2027, 2, 28), new Date(2027, 9, 31)]) {
                const tomorrow = new Date(start);
                tomorrow.setDate(start.getDate() + 1);
                const status = collectionHealth({
                    order,
                    startedAt: +start,
                    now: +start + 120000,
                    previous: { order, failures: 6 },
                    result: failure,
                });
                assert.ok(!deferred(status, order, +tomorrow));
                assert.ok(status.nextRetry <= +start + 24 * hour);
            }
        } finally {
            if (old === undefined) delete process.env.TZ;
            else process.env.TZ = old;
        }
    });

    it('notifies once per outage, once on expiry, and again only after recovery', () => {
        const good = collectionHealth({ order, now, result: success });
        const failed = collectionHealth({ order, now: now + 1, result: failure, previous: good, expires: now + hour });
        assert.equal(failed.lastSuccess, now);
        assert.ok(needsNotification(failed, good));
        assert.ok(!needsNotification(failed, failed));
        const expired = { ...failed, daysUntilExpiry: -1 };
        assert.ok(needsNotification(expired, failed));
        assert.ok(!needsNotification(expired, expired));
        assert.ok(!needsNotification(good, expired));
        assert.ok(needsNotification(failed, good));
    });

    it('summarizes mixed results and never publishes infinite deadlines', async () => {
        const good = collectionHealth({
            order,
            now,
            result: success,
            expires: now + 48 * hour,
            nextRenewal: now + hour,
        });
        const failed = collectionHealth({ order, now, result: failure });
        const all = summarize([good, failed], null, now, now - 1);
        assert.deepEqual(all, {
            renewalFailed: true,
            lastError: failure.error,
            lastSuccess: now - 1,
            nextRenewal: now + hour,
            nextRetry: now + hour,
            daysUntilExpiry: 2,
        });
        const empty = summarize([], 'no config', now);
        assert.equal(empty.nextRetry, 0);
        assert.equal(empty.daysUntilExpiry, null);
        const writes = {};
        await publishHealth(
            {
                setObjectNotExistsAsync: async (id, obj) => assert.equal(obj.common.write, false),
                setStateChangedAsync: async (id, value, ack) => {
                    assert.ok(ack);
                    writes[id] = value;
                },
            },
            'info',
            failed,
        );
        assert.equal(Object.keys(writes).length, 6);
        assert.equal(writes['info.renewalFailed'], true);
        assert.equal(writes['info.daysUntilExpiry'], null);
    });
});
