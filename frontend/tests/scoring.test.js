import test from 'node:test'
import assert from 'node:assert/strict'
import { computeHealthScore } from '../src/utils/scoring.js'
import { breakdownView, budgetsView, costView, forecastView, idleSignalsView } from '../src/utils/cost.js'

test('scores require complete coverage and the backend scoring contract', () => {
  const data = { status: 'complete', coverage: { status: 'complete' }, health_score: { method: 'weighted_applicable_rule_families_v1', value: 50 } }
  assert.equal(computeHealthScore(data), 50)
  for (const value of [null, undefined, NaN, -1, 101]) assert.equal(computeHealthScore({ ...data, health_score: { ...data.health_score, value } }), null)
  assert.equal(computeHealthScore({ ...data, status: 'partial' }), null)
  assert.equal(computeHealthScore({ ...data, health_score: { value: 100 } }), null)
  assert.equal(computeHealthScore([]), null)
})
test('cost percentage uses the backend completed-month comparison, never month-to-date totals', () => {
  const data = { current_month: { status: 'complete', amount: 3, currency: 'EUR' },
    monthly_trend: [{ amount: 100 }, { amount: 120 }], comparison: { status: 'complete', percentage: 20,
      previous_period: { start: '2026-09-01' }, current_period: { start: '2026-10-01' } } }
  assert.equal(costView(data).percentage, 20)
  assert.equal(costView(data).amount, 3)
  assert.match(costView(data).comparisonLabel, /2026-09 → 2026-10/)
  assert.equal(costView({ ...data, comparison: undefined }).percentage, null)
})
test('billing failures are unavailable and real zero stays zero', () => {
  assert.equal(costView({ current_month: { amount: 0, status: 'failed' } }).amount, null)
  assert.equal(costView({ current_month: { amount: 0, status: 'complete' } }).amount, 0)
  assert.equal(costView({}).percentage, null)
})

test('FinOps helpers preserve forecast estimation, budget states, tag attribution, and idle signals', () => {
  const f = forecastView({
    forecast: { status: 'complete', amount: 45.68, currency: 'USD', lower_bound: 38.1, upper_bound: 54.25, prediction_interval_level: 80 },
  })
  assert.equal(f.available, true)
  assert.equal(f.amount, 45.68)
  assert.equal(f.lower, 38.1)
  assert.equal(forecastView({ forecast: { status: 'unpermitted', amount: 0 } }).available, false)

  const b = budgetsView({
    budgets: { status: 'complete', exceeded_count: 1, warning_count: 0, items: [{ name: 'cap', state: 'exceeded' }] },
  })
  assert.equal(b.exceededCount, 1)
  assert.equal(b.items.length, 1)

  const tag = breakdownView({
    by_tag: {
      status: 'complete',
      tag_key: 'Environment',
      untagged_amount: 10,
      untagged_percentage: 25,
      items: [{ tag_value: 'prod', amount: 30, currency: 'USD', untagged: false }, { tag_value: '(untagged)', amount: 10, currency: 'USD', untagged: true }],
    },
  }, 'tag')
  assert.equal(tag.untaggedPercentage, 25)
  assert.equal(tag.items[1].untagged, true)

  const idle = idleSignalsView({
    idle_signals: { status: 'partial', signals: [{ signal_type: 'UNATTACHED_EBS_VOLUME' }], counts: { unattached_ebs_volumes: 1 } },
  })
  assert.equal(idle.status, 'partial')
  assert.equal(idle.signals.length, 1)
})
