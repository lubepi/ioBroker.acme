"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.challengeFingerprint = challengeFingerprint;
exports.orderKey = orderKey;
exports.deferred = deferred;
exports.collectionHealth = collectionHealth;
exports.summarize = summarize;
exports.needsNotification = needsNotification;
exports.publishHealth = publishHealth;
const node_crypto_1 = require("node:crypto");
const hour = 3_600_000;
const day = 24 * hour;
/** Never store credentials or an unkeyed digest of them in the public run report. */
function challengeFingerprint(config, secret) {
    const settings = Object.entries(config)
        .filter(([name]) => /^(?:dns01|http01|acmeDns)/.test(name) || name === 'bind' || name === 'port')
        .sort(([a], [b]) => a.localeCompare(b, 'en'));
    return (0, node_crypto_1.createHmac)('sha256', secret).update('acme:retry:v1:').update(JSON.stringify(settings)).digest('base64url');
}
function orderKey(names, staging, fingerprint) {
    return JSON.stringify([
        staging,
        fingerprint,
        ...new Set(names
            .map(name => name.trim().toLowerCase())
            .filter(Boolean)
            .sort()),
    ]);
}
/** A scheduled check must not turn a failed order into a tight retry loop. */
function deferred(previous, order, now) {
    // Scheduled starts can vary by a few seconds. Do not lose an entire run to that jitter.
    return (!!previous && previous.order === order && previous.nextRetry > now + 60_000 && previous.nextRetry <= now + day);
}
function retryDeadline(startedAt, failures) {
    const tomorrow = new Date(startedAt);
    tomorrow.setDate(tomorrow.getDate() + 1);
    // A daily run at the same local time can be only 23 hours away at the DST transition.
    return Math.min(tomorrow.getTime(), startedAt + Math.min(day, hour * 2 ** (failures - 1)));
}
function collectionHealth(outcome) {
    const { order, now, result, expires, nextRenewal } = outcome;
    const previous = outcome.previous?.order === order ? outcome.previous : undefined;
    const failed = result.result === 'failed';
    const failures = result.deferred ? previous?.failures || 0 : result.retryable ? (previous?.failures || 0) + 1 : 0;
    // 1, 2, 4, 8, 16, 24 hours. Retry at the next scheduled run after the deadline.
    const nextRetry = result.deferred
        ? previous?.nextRetry || 0
        : failures
            ? retryDeadline(outcome.startedAt ?? now, failures)
            : 0;
    return {
        order,
        failures,
        nextRetry,
        lastSuccess: failed ? previous?.lastSuccess || 0 : now,
        lastError: failed ? result.error || 'Certificate order failed' : '',
        renewalFailed: failed,
        daysUntilExpiry: expires ? Math.floor((expires - now) / day) : null,
        nextRenewal: nextRenewal || 0,
    };
}
function summarize(health, error, now, lastSuccess = 0) {
    const first = health.find(item => item.renewalFailed);
    const failed = !!error || !!first;
    const earliest = (values) => {
        const scheduled = values.filter(value => value > 0);
        return scheduled.length ? Math.min(...scheduled) : 0;
    };
    const expires = health.map(item => item.daysUntilExpiry).filter(value => value !== null);
    return {
        lastSuccess: failed || !health.length ? lastSuccess : now,
        lastError: error || first?.lastError || '',
        renewalFailed: failed,
        daysUntilExpiry: expires.length ? Math.min(...expires) : null,
        nextRenewal: earliest(health.map(item => item.nextRenewal)),
        nextRetry: earliest(health.map(item => item.nextRetry)),
    };
}
function needsNotification(current, previous) {
    const expired = (value) => value.daysUntilExpiry !== null && value.daysUntilExpiry < 0;
    return (current.renewalFailed &&
        (!previous?.renewalFailed || previous.order !== current.order || (expired(current) && !expired(previous))));
}
const metrics = {
    lastSuccess: { type: 'number', role: 'date', name: 'Last successful certificate check or order' },
    lastError: { type: 'string', role: 'text', name: 'Last certificate error' },
    renewalFailed: { type: 'boolean', role: 'indicator.alarm', name: 'Certificate check or order failed' },
    daysUntilExpiry: { type: 'number', role: 'value', name: 'Full days until certificate expiry' },
    nextRenewal: { type: 'number', role: 'date', name: 'Planned certificate renewal' },
    nextRetry: { type: 'number', role: 'date', name: 'Earliest retry after failed order' },
};
async function publishHealth(adapter, prefix, health) {
    for (const key of Object.keys(metrics)) {
        const id = `${prefix}.${key}`;
        await adapter.setObjectNotExistsAsync(id, {
            type: 'state',
            common: { ...metrics[key], read: true, write: false },
            native: {},
        });
        await adapter.setStateChangedAsync(id, health[key], true);
    }
}
