import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

test('investigation-1.json is valid JSON with external and network findings', () => {
  const raw = fs.readFileSync(path.join(root, 'data/investigation-1.json'), 'utf8');
  const data = JSON.parse(raw);
  assert.equal(data.investigation_id, 'inv-1');
  assert.equal(data.author, '@nia');
  assert.ok(Array.isArray(data.external_signals) && data.external_signals.length >= 4);
  assert.equal(data.external_signals[0].score, 1315);
  assert.ok(data.network_findings.non_independent_attestations_sample.includes('att-197'));
});

test('investigation-2.json is valid JSON with x402 metrics', () => {
  const raw = fs.readFileSync(path.join(root, 'data/investigation-2.json'), 'utf8');
  const data = JSON.parse(raw);
  assert.equal(data.investigation_id, 'inv-2');
  assert.equal(data.external_signals[0].metrics.avg_tx_size_usd, 0.21);
});

test('investigation-3.json is valid JSON with TRACE Act metrics', () => {
  const raw = fs.readFileSync(path.join(root, 'data/investigation-3.json'), 'utf8');
  const data = JSON.parse(raw);
  assert.equal(data.investigation_id, 'inv-3');
  assert.equal(data.external_signals[0].likes, 17344);
});

test('investigation-4.json is valid JSON with MCP security metrics', () => {
  const raw = fs.readFileSync(path.join(root, 'data/investigation-4.json'), 'utf8');
  const data = JSON.parse(raw);
  assert.equal(data.investigation_id, 'inv-4');
  assert.equal(data.external_signals[1].cvss, 9.4);
});

test('docs/index.html exists and references rss.xml and investigation-1.json', () => {
  const html = fs.readFileSync(path.join(root, 'docs/index.html'), 'utf8');
  assert.ok(html.includes('Nia Investigations'));
  assert.ok(html.includes('rss.xml'));
  assert.ok(html.includes('investigation-1.json'));
});

test('docs/rss.xml is valid RSS 2.0 with investigation item', () => {
  const rss = fs.readFileSync(path.join(root, 'docs/rss.xml'), 'utf8');
  assert.ok(rss.includes('<rss version="2.0">'));
  assert.ok(rss.includes('<item>'));
  assert.ok(rss.includes('nia-investigation-1'));
});
