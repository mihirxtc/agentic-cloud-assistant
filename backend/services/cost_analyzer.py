"""Cost Explorer, AWS Budgets, forecasts, tag attribution, and idle-resource FinOps signals."""
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation
import re

from botocore.exceptions import ClientError
from dateutil.relativedelta import relativedelta

from services.aws_connection import get_connection

TAG_KEY_RE = re.compile(r"^[A-Za-z0-9 _.:/=+\-@]{1,128}$")
MAX_BREAKDOWN_ITEMS = 15


def utc_today():
    return datetime.now(timezone.utc).date()


def _bounds(start, end):
    return {'start': start.isoformat(), 'end': end.isoformat(), 'end_exclusive': True}


def _client_error_code(error):
    if isinstance(error, ClientError):
        return str(error.response.get('Error', {}).get('Code', '') or '')
    return ''


def _is_access_denied(error):
    code = _client_error_code(error)
    return code in ('AccessDenied', 'AccessDeniedException', 'UnauthorizedOperation', 'UnrecognizedClientException')


def _query(start, end, grouped=False, group_by=None):
    """Collect every page or report failure; incomplete totals are never zero."""
    if start >= end:
        return {'status': 'not_available', 'rows': [], 'reason': 'No completed days in this period'}
    rows, seen = [], set()
    request = {'TimePeriod': {'Start': start.isoformat(), 'End': end.isoformat()},
               'Granularity': 'MONTHLY', 'Metrics': ['UnblendedCost']}
    if group_by is not None:
        request['GroupBy'] = group_by
    elif grouped:
        request['GroupBy'] = [{'Type': 'DIMENSION', 'Key': 'SERVICE'}]
    try:
        ce = get_connection().client('ce', region_name='us-east-1')
        while True:
            page = ce.get_cost_and_usage(**request)
            batch = page.get('ResultsByTime')
            if not isinstance(batch, list):
                raise ValueError('Invalid billing response')
            rows.extend(batch)
            token = page.get('NextPageToken')
            if not token:
                break
            if not isinstance(token, str) or token in seen:
                raise ValueError('Billing pagination did not advance')
            seen.add(token)
            request['NextPageToken'] = token
        return {'status': 'complete' if rows else 'not_available', 'rows': rows,
                'reason': None if rows else 'Cost Explorer returned no data for this period'}
    except Exception as error:
        if _is_access_denied(error):
            return {'status': 'unpermitted', 'rows': [], 'reason': 'Cost Explorer access is not permitted (ce:GetCostAndUsage).'}
        return {'status': 'failed', 'rows': [], 'reason': 'Cost Explorer data unavailable; check billing access and retry'}


def _money(metric):
    if not isinstance(metric, dict) or 'Amount' not in metric or 'Unit' not in metric:
        raise ValueError('Invalid cost metric')
    amount = Decimal(str(metric['Amount']))
    unit = metric['Unit']
    if not amount.is_finite() or not isinstance(unit, str) or not unit:
        raise ValueError('Invalid cost metric')
    return amount, unit


def _totals(rows):
    output = []
    seen = set()
    for row in rows:
        period = row['TimePeriod']
        start, end = date.fromisoformat(period['Start']), date.fromisoformat(period['End'])
        if start >= end or (start, end) in seen:
            raise ValueError('Invalid or repeated billing period')
        seen.add((start, end))
        amount, currency = _money(row['Total']['UnblendedCost'])
        output.append({'month': start.strftime('%Y-%m'), 'amount': float(amount.quantize(Decimal('.01'))),
                       'currency': currency, **_bounds(start, end), 'estimated': bool(row.get('Estimated', True)),
                       'complete_month': start.day == 1 and end == start + relativedelta(months=1),
                       'status': 'complete'})
    return sorted(output, key=lambda item: item['start'])


def get_current_month_cost(as_of=None):
    today = as_of or utc_today()
    start = today.replace(day=1)
    response = _query(start, today)
    result = {'amount': None, 'currency': None, 'period': f'{start} to {today} (end exclusive)',
              **_bounds(start, today), 'status': response['status'], 'estimated': None}
    if response['status'] == 'complete':
        try:
            totals = _totals(response['rows'])
            if len(totals) != 1 or totals[0]['start'] != start.isoformat() or totals[0]['end'] != today.isoformat():
                raise ValueError('Unexpected month-to-date period')
            result.update({k: totals[0][k] for k in ('amount', 'currency', 'estimated')})
            return result
        except (KeyError, TypeError, ValueError, InvalidOperation):
            result['status'] = 'failed'
    result['error'] = response.get('reason') or 'Cost Explorer returned an invalid month-to-date result'
    return result


def _history(months, as_of):
    if not isinstance(months, int) or isinstance(months, bool) or not 1 <= months <= 12:
        raise ValueError('months must be between 1 and 12')
    end = as_of.replace(day=1)
    start = end - relativedelta(months=months)
    response = _query(start, end)
    result = {'status': response['status'], 'items': [], **_bounds(start, end)}
    if response['status'] == 'complete':
        try:
            items = _totals(response['rows'])
            expected = [(start + relativedelta(months=i)).isoformat() for i in range(months)]
            if [item['start'] for item in items] != expected or not all(item['complete_month'] for item in items):
                raise ValueError('Historical months are missing or incomplete')
            if len({item['currency'] for item in items}) > 1:
                raise ValueError('Historical currencies differ')
            result['items'] = items
            return result
        except (KeyError, TypeError, ValueError, InvalidOperation):
            result['status'] = 'failed'
    result['error'] = response.get('reason') or 'Completed-month history is missing or invalid'
    return result


def get_monthly_trend(months=3, as_of=None):
    """Only completed calendar months; empty means unavailable, never zero spend."""
    return _history(months, as_of or utc_today())['items']


def _grouped_breakdown(as_of, *, group_type, group_key, label_key, max_items=None, strip_prefix=''):
    start = as_of.replace(day=1)
    group_by = [{'Type': group_type, 'Key': group_key}]
    response = _query(start, as_of, grouped=(group_type == 'DIMENSION' and group_key == 'SERVICE'), group_by=group_by)
    result = {
        'status': response['status'],
        'items': [],
        'dimension': group_key,
        'group_type': group_type,
        **_bounds(start, as_of),
    }
    if response['status'] == 'complete':
        try:
            entries, seen = {}, set()
            estimated = False
            for row in response['rows']:
                if row['TimePeriod'] != {'Start': start.isoformat(), 'End': as_of.isoformat()}:
                    raise ValueError('Unexpected grouped billing period')
                estimated |= bool(row.get('Estimated', True))
                groups = row['Groups']
                if not isinstance(groups, list):
                    raise ValueError('Missing breakdown groups')
                for group in groups:
                    raw_name = group['Keys'][0]
                    if not isinstance(raw_name, str) or not raw_name or raw_name in seen:
                        raise ValueError('Repeated or invalid breakdown group')
                    seen.add(raw_name)
                    display_name = raw_name
                    is_untagged = False
                    if strip_prefix and raw_name.startswith(strip_prefix):
                        suffix = raw_name[len(strip_prefix):]
                        if not suffix:
                            display_name = '(untagged)'
                            is_untagged = True
                        else:
                            display_name = suffix
                    amount, unit = _money(group['Metrics']['UnblendedCost'])
                    item = {
                        label_key: display_name,
                        'amount': float(amount.quantize(Decimal('.01'))),
                        'currency': unit,
                    }
                    if strip_prefix:
                        item['untagged'] = is_untagged
                    entries[raw_name] = item
            if len({item['currency'] for item in entries.values()}) > 1:
                raise ValueError('Breakdown currencies differ')
            ordered = sorted((v for v in entries.values() if v['amount'] != 0), key=lambda v: v['amount'], reverse=True)
            total_positive = sum(Decimal(str(v['amount'])) for v in ordered if v['amount'] > 0)
            if strip_prefix:
                untagged_amount = sum(Decimal(str(v['amount'])) for v in ordered if v.get('untagged') and v['amount'] > 0)
                result['untagged_amount'] = float(untagged_amount.quantize(Decimal('.01')))
                result['untagged_percentage'] = (
                    float((untagged_amount / total_positive * 100).quantize(Decimal('.1')))
                    if total_positive > 0 else None
                )
            if max_items is not None and len(ordered) > max_items:
                result['total_groups'] = len(ordered)
                ordered = ordered[:max_items]
            result.update(items=ordered, estimated=estimated)
            return result
        except (KeyError, IndexError, TypeError, ValueError, InvalidOperation):
            result['status'] = 'failed'
    result['error'] = response.get('reason') or f'Cost Explorer returned an invalid {group_key.lower()} breakdown'
    return result


def _services(as_of):
    return _grouped_breakdown(as_of, group_type='DIMENSION', group_key='SERVICE', label_key='service')


def get_cost_by_service(as_of=None):
    return _services(as_of or utc_today())['items']


def get_cost_by_region(as_of=None):
    return _grouped_breakdown(as_of or utc_today(), group_type='DIMENSION', group_key='REGION', label_key='region', max_items=MAX_BREAKDOWN_ITEMS)


def get_cost_by_usage_type(as_of=None):
    return _grouped_breakdown(as_of or utc_today(), group_type='DIMENSION', group_key='USAGE_TYPE', label_key='usage_type', max_items=MAX_BREAKDOWN_ITEMS)


def get_cost_by_tag(tag_key, as_of=None):
    today = as_of or utc_today()
    clean_key = (tag_key or '').strip()
    if not clean_key:
        return {
            'status': 'not_available',
            'tag_key': None,
            'items': [],
            'reason': 'Provide an activated cost-allocation tag key to inspect tag attribution.',
            **_bounds(today.replace(day=1), today),
        }
    if not TAG_KEY_RE.fullmatch(clean_key):
        raise ValueError('Invalid cost-allocation tag key')
    result = _grouped_breakdown(
        today,
        group_type='TAG',
        group_key=clean_key,
        label_key='tag_value',
        max_items=MAX_BREAKDOWN_ITEMS,
        strip_prefix=f'{clean_key}$',
    )
    result['tag_key'] = clean_key
    return result


def get_cost_forecast(as_of=None, prediction_interval_level=80):
    """Fetch Cost Explorer month-end forecast; always marked as an AWS estimate."""
    today = as_of or utc_today()
    if prediction_interval_level not in (80, 95):
        raise ValueError('prediction_interval_level must be 80 or 95')
    end = today.replace(day=1) + relativedelta(months=1)
    base = {
        'status': 'not_available',
        'amount': None,
        'currency': None,
        'lower_bound': None,
        'upper_bound': None,
        'prediction_interval_level': prediction_interval_level,
        'period': f'{today} to {end} (end exclusive)',
        **_bounds(today, end),
        'estimated': True,
        'is_forecast': True,
        'note': 'AWS Cost Explorer estimate for remaining current-month spend; not invoiced charges.',
    }
    if today >= end:
        base['error'] = 'No remaining days in current month to forecast'
        return base
    try:
        ce = get_connection().client('ce', region_name='us-east-1')
        response = ce.get_cost_forecast(
            TimePeriod={'Start': today.isoformat(), 'End': end.isoformat()},
            Metric='UNBLENDED_COST',
            Granularity='MONTHLY',
            PredictionIntervalLevel=prediction_interval_level,
        )
        if not isinstance(response, dict) or not isinstance(response.get('Total'), dict):
            raise ValueError('Invalid forecast response')
        amount, currency = _money(response['Total'])
        lower_bound = upper_bound = None
        by_time = response.get('ForecastResultsByTime')
        if isinstance(by_time, list) and len(by_time) == 1 and isinstance(by_time[0], dict):
            row = by_time[0]
            if row.get('PredictionIntervalLowerBound') is not None:
                lb = Decimal(str(row['PredictionIntervalLowerBound']))
                if lb.is_finite():
                    lower_bound = float(lb.quantize(Decimal('.01')))
            if row.get('PredictionIntervalUpperBound') is not None:
                ub = Decimal(str(row['PredictionIntervalUpperBound']))
                if ub.is_finite():
                    upper_bound = float(ub.quantize(Decimal('.01')))
        return {
            **base,
            'status': 'complete',
            'amount': float(amount.quantize(Decimal('.01'))),
            'currency': currency,
            'lower_bound': lower_bound,
            'upper_bound': upper_bound,
        }
    except ClientError as error:
        code = _client_error_code(error)
        if _is_access_denied(error):
            return {**base, 'status': 'unpermitted', 'error': 'Cost Explorer forecast access is not permitted (ce:GetCostForecast).'}
        if code == 'DataUnavailableException':
            return {**base, 'status': 'not_available', 'error': 'AWS Cost Explorer does not have enough historical data to generate a forecast.'}
        return {**base, 'status': 'failed', 'error': 'Cost Explorer forecast unavailable; check billing access and retry.'}
    except Exception:
        return {**base, 'status': 'failed', 'error': 'Cost Explorer forecast unavailable; check billing access and retry.'}


def get_budgets_status():
    """Fetch AWS Budgets status with graceful unpermitted/unavailable fallback."""
    base = {
        'status': 'not_available',
        'items': [],
        'exceeded_count': 0,
        'warning_count': 0,
        'scope': 'Account-level AWS Budgets via budgets:ViewBudget / DescribeBudgets.',
    }
    connection = get_connection()
    account_id = getattr(connection, 'account_id', '') or ''
    if not account_id:
        return {**base, 'error': 'Verified AWS account ID is unavailable for Budgets inspection.'}
    try:
        client = connection.client('budgets', region_name='us-east-1')
        raw_budgets, seen_tokens = [], set()
        token = None
        while True:
            kwargs = {'AccountId': account_id, 'MaxResults': 50}
            if token:
                kwargs['NextToken'] = token
            page = client.describe_budgets(**kwargs)
            if not isinstance(page, dict):
                raise ValueError('Invalid budgets response')
            batch = page.get('Budgets') or []
            if not isinstance(batch, list):
                raise ValueError('Invalid budgets list')
            raw_budgets.extend(batch)
            token = page.get('NextToken')
            if not token:
                break
            if not isinstance(token, str) or token in seen_tokens:
                raise ValueError('Budgets pagination did not advance')
            seen_tokens.add(token)
    except ClientError as error:
        code = _client_error_code(error)
        if _is_access_denied(error):
            return {**base, 'status': 'unpermitted', 'error': 'AWS Budgets permission (budgets:ViewBudget) is not granted; budget status is unknown.'}
        if code == 'NotFoundException':
            return {**base, 'status': 'complete', 'items': []}
        return {**base, 'status': 'failed', 'error': 'AWS Budgets data unavailable; check permissions and retry.'}
    except Exception:
        return {**base, 'status': 'failed', 'error': 'AWS Budgets data unavailable; check permissions and retry.'}

    items = []
    exceeded_count = 0
    warning_count = 0
    for budget in raw_budgets:
        if not isinstance(budget, dict):
            continue
        name = str(budget.get('BudgetName') or 'unnamed-budget')
        budget_type = str(budget.get('BudgetType') or 'UNKNOWN')
        time_unit = str(budget.get('TimeUnit') or 'UNKNOWN')
        limit_amount = limit_unit = actual_amount = actual_unit = forecast_amount = forecast_unit = None
        try:
            if isinstance(budget.get('BudgetLimit'), dict):
                limit_amount, limit_unit = _money(budget['BudgetLimit'])
        except (ValueError, InvalidOperation):
            limit_amount = limit_unit = None
        calc = budget.get('CalculatedSpend') if isinstance(budget.get('CalculatedSpend'), dict) else {}
        try:
            if isinstance(calc.get('ActualSpend'), dict):
                actual_amount, actual_unit = _money(calc['ActualSpend'])
        except (ValueError, InvalidOperation):
            actual_amount = actual_unit = None
        try:
            if isinstance(calc.get('ForecastedSpend'), dict):
                forecast_amount, forecast_unit = _money(calc['ForecastedSpend'])
        except (ValueError, InvalidOperation):
            forecast_amount = forecast_unit = None

        actual_pct = forecast_pct = None
        if limit_amount is not None and limit_amount > 0:
            if actual_amount is not None and actual_unit == limit_unit:
                actual_pct = float((actual_amount / limit_amount * 100).quantize(Decimal('.1')))
            if forecast_amount is not None and forecast_unit == limit_unit:
                forecast_pct = float((forecast_amount / limit_amount * 100).quantize(Decimal('.1')))

        if actual_pct is not None and actual_pct >= 100:
            state = 'exceeded'
            exceeded_count += 1
        elif forecast_pct is not None and forecast_pct >= 100:
            state = 'forecast_exceeded'
            warning_count += 1
        elif actual_pct is not None and actual_pct >= 80:
            state = 'warning'
            warning_count += 1
        elif actual_pct is not None:
            state = 'ok'
        else:
            state = 'unknown'

        items.append({
            'name': name,
            'budget_type': budget_type,
            'time_unit': time_unit,
            'limit': float(limit_amount.quantize(Decimal('.01'))) if limit_amount is not None else None,
            'currency': limit_unit or actual_unit,
            'actual_spend': float(actual_amount.quantize(Decimal('.01'))) if actual_amount is not None else None,
            'forecasted_spend': float(forecast_amount.quantize(Decimal('.01'))) if forecast_amount is not None else None,
            'actual_percentage': actual_pct,
            'forecast_percentage': forecast_pct,
            'state': state,
            'estimated': True,
        })

    return {
        'status': 'complete',
        'items': sorted(items, key=lambda item: (item['state'] != 'exceeded', item['state'] != 'forecast_exceeded', -(item['actual_percentage'] or -1), item['name'])),
        'exceeded_count': exceeded_count,
        'warning_count': warning_count,
        'scope': 'Account-level AWS Budgets via budgets:ViewBudget / DescribeBudgets.',
    }


def analyze_idle_resources(scan_data, sg_usage=None):
    """Correlate deterministic idle-resource signals from existing read-only scan data.

    Never fabricates dollar savings and distinguishes unknown coverage from verified zero.
    """
    scan = scan_data if isinstance(scan_data, dict) else {}
    ec2 = scan.get('ec2') if isinstance(scan.get('ec2'), dict) else {}
    ebs = scan.get('ebs') if isinstance(scan.get('ebs'), dict) else {}
    sgu = sg_usage if isinstance(sg_usage, dict) else {}

    def _service_cov(section, field):
        if not section or section.get('status') == 'error' or section.get('coverage') == 'failed':
            return 'unknown'
        if not isinstance(section.get(field), list):
            return 'unknown'
        return 'complete' if section.get('coverage') == 'complete' and section.get('inventory_complete', True) else 'partial'

    ec2_cov = _service_cov(ec2, 'instances')
    ebs_cov = _service_cov(ebs, 'volumes')
    sg_cov = (
        'unknown'
        if not sgu or sgu.get('status') == 'error' or sgu.get('coverage') == 'failed' or sgu.get('unused_sg_ids') is None
        else ('complete' if sgu.get('coverage') == 'complete' else 'partial')
    )

    signals = []
    counts = {
        'stopped_ec2_with_ebs': None,
        'unattached_ebs_volumes': None,
        'unattached_ebs_total_gb': None,
        'unattached_security_groups': None,
    }

    # 1. Stopped EC2 instances with attached EBS volumes
    if ec2_cov != 'unknown' and ebs_cov != 'unknown':
        volumes_by_instance = {}
        for vol in ebs.get('volumes', []):
            if not isinstance(vol, dict):
                continue
            for att in vol.get('attachments', []) or []:
                inst_id = att.get('instance_id') if isinstance(att, dict) else None
                if inst_id:
                    volumes_by_instance.setdefault(inst_id, []).append(vol)
        stopped_with_ebs = []
        for inst in ec2.get('instances', []):
            if not isinstance(inst, dict) or inst.get('state') != 'stopped':
                continue
            inst_id = inst.get('id') or 'unknown'
            attached = volumes_by_instance.get(inst_id, [])
            if attached:
                total_gb = sum(int(v.get('size_gb') or 0) for v in attached if isinstance(v.get('size_gb'), int))
                stopped_with_ebs.append({
                    'signal_type': 'STOPPED_EC2_WITH_ATTACHED_EBS',
                    'severity': 'MEDIUM',
                    'resource_id': inst_id,
                    'resource_type': 'EC2_INSTANCE',
                    'title': f'Stopped EC2 instance retains {len(attached)} attached EBS volume(s) ({total_gb} GiB)',
                    'details': {
                        'instance_name': inst.get('name') or '',
                        'instance_type': inst.get('type') or '',
                        'volume_ids': [v.get('id') for v in attached if v.get('id')],
                        'total_ebs_gb': total_gb,
                    },
                    'caveat': 'Stopped EC2 instances do not incur compute charges, but attached EBS volumes still incur storage charges. Confirm whether the instance or a snapshot is required before terminating.',
                })
        counts['stopped_ec2_with_ebs'] = len(stopped_with_ebs)
        signals.extend(stopped_with_ebs)

    # 2. Unattached ('available') EBS volumes
    if ebs_cov != 'unknown':
        unattached = []
        total_unattached_gb = 0
        for vol in ebs.get('volumes', []):
            if not isinstance(vol, dict):
                continue
            attachments = vol.get('attachments') or []
            if vol.get('state') == 'available' and not attachments:
                size_gb = vol.get('size_gb') if isinstance(vol.get('size_gb'), int) else 0
                total_unattached_gb += size_gb
                vol_id = vol.get('id') or 'unknown'
                unattached.append({
                    'signal_type': 'UNATTACHED_EBS_VOLUME',
                    'severity': 'MEDIUM',
                    'resource_id': vol_id,
                    'resource_type': 'EBS_VOLUME',
                    'title': f'Unattached EBS volume ({size_gb} GiB {vol.get("volume_type") or "volume"})',
                    'details': {
                        'volume_name': vol.get('name') or '',
                        'size_gb': size_gb,
                        'volume_type': vol.get('volume_type') or '',
                        'availability_zone': vol.get('availability_zone') or '',
                    },
                    'caveat': 'Available EBS volumes continue incurring storage charges. Create a snapshot and confirm no automation or workload expects this volume before deleting.',
                })
        counts['unattached_ebs_volumes'] = len(unattached)
        counts['unattached_ebs_total_gb'] = total_unattached_gb
        signals.extend(unattached)

    # 3. Unattached non-default security groups (hygiene/drift signal; no direct AWS charge)
    if sg_cov != 'unknown':
        groups_by_id = {
            g.get('id'): g for g in (sgu.get('security_groups') or [])
            if isinstance(g, dict) and g.get('id')
        }
        unused_non_default = []
        for sg_id in sgu.get('unused_sg_ids') or []:
            meta = groups_by_id.get(sg_id, {})
            if meta.get('name') == 'default':
                continue
            unused_non_default.append(sg_id)
        counts['unattached_security_groups'] = len(unused_non_default)
        if unused_non_default:
            signals.append({
                'signal_type': 'UNATTACHED_SECURITY_GROUP',
                'severity': 'LOW',
                'resource_id': ', '.join(unused_non_default[:5]) + (f' (+{len(unused_non_default) - 5} more)' if len(unused_non_default) > 5 else ''),
                'resource_type': 'EC2_SECURITY_GROUP',
                'title': f'{len(unused_non_default)} non-default security group(s) have no observed ENI attachments',
                'details': {'sg_ids': unused_non_default, 'count': len(unused_non_default)},
                'caveat': 'ENI associations only. Security groups incur no direct AWS fee and may still be referenced by launch templates, Auto Scaling groups, Lambda, or other SG rules; do not infer deletion safety from ENI count alone.',
            })

    cov_values = (ec2_cov, ebs_cov, sg_cov)
    if all(v == 'complete' for v in cov_values):
        status = 'complete'
    elif all(v == 'unknown' for v in cov_values):
        status = 'not_available'
    else:
        status = 'partial'

    return {
        'status': status,
        'signals': signals,
        'counts': counts,
        'coverage': {'ec2': ec2_cov, 'ebs': ebs_cov, 'sg_usage': sg_cov},
        'caveat': 'Deterministic inventory signals correlated from read-only scan data; no dollar savings are fabricated and cleanup requires operator verification.',
    }


def detect_cost_anomaly(monthly_trend):
    """Compare the latest two contiguous completed months in a single currency."""
    unknown = {'status': 'not_available', 'detected': None, 'percentage': None,
               'message': 'Two comparable completed months are required', 'basis': 'completed_calendar_months'}
    if len(monthly_trend) < 2:
        return unknown
    try:
        previous, current = monthly_trend[-2:]
        for item in (previous, current):
            start, end = date.fromisoformat(item['start']), date.fromisoformat(item['end'])
            if item.get('status') != 'complete' or not item.get('complete_month') or start.day != 1 or end != start + relativedelta(months=1):
                return unknown
        if previous['end'] != current['start'] or previous['currency'] != current['currency']:
            return unknown
        old, new = Decimal(str(previous['amount'])), Decimal(str(current['amount']))
        if not old.is_finite() or not new.is_finite() or old <= 0 or new < 0:
            return {**unknown, 'message': 'Percentage comparison is unavailable for zero or negative billing baselines'}
        change = (new - old) / old * 100
        return {'status': 'complete', 'detected': change >= 20, 'percentage': float(change.quantize(Decimal('.1'))),
                'basis': 'completed_calendar_months', 'current_period': {k: current[k] for k in ('start', 'end', 'amount', 'currency')},
                'previous_period': {k: previous[k] for k in ('start', 'end', 'amount', 'currency')},
                'estimated': previous.get('estimated', True) or current.get('estimated', True),
                'message': f"{previous['month']} to {current['month']}: {change:+.1f}% ({old:.2f} → {new:.2f} {current['currency']})."}
    except (KeyError, TypeError, ValueError, InvalidOperation):
        return unknown


def get_cost_report(months=3, as_of=None, *, tag_key='', include_optional=True):
    today = as_of or utc_today()
    current = get_current_month_cost(today)
    history = _history(months, today)
    services = _services(today)
    core_errors = {
        name: value['error']
        for name, value in (('current_month', current), ('monthly_trend', history), ('by_service', services))
        if value.get('error')
    }
    statuses = [current['status'], history['status'], services['status']]
    comparison = detect_cost_anomaly(history['items'])

    coverage = {
        'current_month': current['status'],
        'monthly_trend': history['status'],
        'by_service': services['status'],
    }
    extra = {}
    if include_optional:
        forecast = get_cost_forecast(today)
        budgets = get_budgets_status()
        by_region = get_cost_by_region(today)
        by_usage_type = get_cost_by_usage_type(today)
        by_tag = get_cost_by_tag(tag_key, today) if (tag_key or '').strip() else {
            'status': 'not_available',
            'tag_key': None,
            'items': [],
            'reason': 'Specify a cost-allocation tag key to inspect tag attribution.',
            **_bounds(today.replace(day=1), today),
        }
        coverage.update({
            'forecast': forecast['status'],
            'budgets': budgets['status'],
            'by_region': by_region['status'],
            'by_usage_type': by_usage_type['status'],
            'by_tag': by_tag['status'],
        })
        extra = {
            'forecast': forecast,
            'budgets': budgets,
            'by_region': by_region['items'],
            'by_usage_type': by_usage_type['items'],
            'by_tag': by_tag,
        }

    return {
        'status': 'complete' if all(s == 'complete' for s in statuses) else 'failed' if all(s == 'failed' for s in statuses) else 'partial',
        'current_month': current,
        'monthly_trend': history['items'],
        'by_service': services['items'],
        'coverage': coverage,
        'comparison': comparison,
        'anomaly': comparison,
        'errors': core_errors,
        'as_of': today.isoformat(),
        'months_fetched': len(history['items']),
        **extra,
    }
