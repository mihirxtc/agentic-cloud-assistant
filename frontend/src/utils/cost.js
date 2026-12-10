export function costView(data) {
  const current = data?.current_month
  const amount = current?.status === 'complete' && Number.isFinite(current.amount) ? current.amount : null
  const comparison = data?.comparison
  const percentage = comparison?.status === 'complete' && comparison.previous_period?.start && comparison.current_period?.start && Number.isFinite(comparison.percentage) ? comparison.percentage : null
  return {
    amount,
    currency: current?.currency || 'currency unavailable',
    percentage,
    comparisonLabel: percentage == null ? 'Comparison unavailable' : `${comparison.previous_period.start.slice(0, 7)} → ${comparison.current_period.start.slice(0, 7)}`,
  }
}

export function forecastView(data) {
  const f = data?.forecast
  const available = f?.status === 'complete' && Number.isFinite(f.amount)
  return {
    available,
    status: f?.status || 'not_available',
    amount: available ? f.amount : null,
    currency: f?.currency || data?.current_month?.currency || 'currency unavailable',
    lower: available && Number.isFinite(f.lower_bound) ? f.lower_bound : null,
    upper: available && Number.isFinite(f.upper_bound) ? f.upper_bound : null,
    interval: f?.prediction_interval_level || 80,
    note: f?.note || 'AWS Cost Explorer estimate; not invoiced spend.',
    error: f?.error || null,
  }
}

export function budgetsView(data) {
  const b = data?.budgets
  if (!b) return { status: 'not_available', items: [], exceededCount: 0, warningCount: 0, error: null }
  return {
    status: b.status || 'not_available',
    items: Array.isArray(b.items) ? b.items : [],
    exceededCount: Number.isFinite(b.exceeded_count) ? b.exceeded_count : 0,
    warningCount: Number.isFinite(b.warning_count) ? b.warning_count : 0,
    error: b.error || null,
  }
}

export function breakdownView(data, dimension = 'service') {
  if (!data) return { status: 'not_available', items: [], tagKey: null, untaggedAmount: null, untaggedPercentage: null, reason: null }
  if (dimension === 'region') {
    const raw = Array.isArray(data.by_region) ? data.by_region : []
    return {
      status: data.coverage?.by_region || (raw.length ? 'complete' : 'not_available'),
      items: raw.map((item) => ({ label: item.region, amount: item.amount, currency: item.currency })),
      tagKey: null,
      untaggedAmount: null,
      untaggedPercentage: null,
      reason: null,
    }
  }
  if (dimension === 'usage_type') {
    const raw = Array.isArray(data.by_usage_type) ? data.by_usage_type : []
    return {
      status: data.coverage?.by_usage_type || (raw.length ? 'complete' : 'not_available'),
      items: raw.map((item) => ({ label: item.usage_type, amount: item.amount, currency: item.currency })),
      tagKey: null,
      untaggedAmount: null,
      untaggedPercentage: null,
      reason: null,
    }
  }
  if (dimension === 'tag') {
    const tag = data.by_tag || {}
    const raw = Array.isArray(tag.items) ? tag.items : []
    return {
      status: tag.status || data.coverage?.by_tag || 'not_available',
      items: raw.map((item) => ({
        label: item.tag_value,
        amount: item.amount,
        currency: item.currency,
        untagged: Boolean(item.untagged),
      })),
      tagKey: tag.tag_key || null,
      untaggedAmount: Number.isFinite(tag.untagged_amount) ? tag.untagged_amount : null,
      untaggedPercentage: Number.isFinite(tag.untagged_percentage) ? tag.untagged_percentage : null,
      reason: tag.reason || tag.error || null,
    }
  }
  const raw = Array.isArray(data.by_service) ? data.by_service : []
  return {
    status: data.coverage?.by_service || (raw.length ? 'complete' : 'not_available'),
    items: raw.map((item) => ({ label: item.service, amount: item.amount, currency: item.currency })),
    tagKey: null,
    untaggedAmount: null,
    untaggedPercentage: null,
    reason: null,
  }
}

export function idleSignalsView(data) {
  const idle = data?.idle_signals
  if (!idle) {
    return { status: 'not_available', signals: [], counts: {}, coverage: {}, caveat: null }
  }
  return {
    status: idle.status || 'not_available',
    signals: Array.isArray(idle.signals) ? idle.signals : [],
    counts: idle.counts || {},
    coverage: idle.coverage || {},
    caveat: idle.caveat || 'Deterministic inventory signals only; no dollar savings are fabricated.',
  }
}
