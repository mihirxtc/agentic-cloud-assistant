"""Calendar-bound billing and failure semantics with a fake Cost Explorer client."""
import asyncio
from datetime import date
from types import SimpleNamespace
from unittest.mock import Mock, AsyncMock

import pytest
from services import cost_analyzer as cost


def total(start, end, amount, unit='USD', estimated=False):
    return {'TimePeriod': {'Start': start, 'End': end}, 'Estimated': estimated,
            'Total': {'UnblendedCost': {'Amount': str(amount), 'Unit': unit}}}


def group(start, end, name, amount, unit='USD'):
    return {'TimePeriod': {'Start': start, 'End': end}, 'Estimated': True,
            'Groups': [{'Keys': [name], 'Metrics': {'UnblendedCost': {'Amount': str(amount), 'Unit': unit}}}]}


@pytest.fixture
def ce(monkeypatch):
    client = Mock()
    client.get_cost_and_usage.return_value = {'ResultsByTime': []}
    monkeypatch.setattr(cost, 'get_connection', lambda: SimpleNamespace(client=lambda *a, **k: client))
    return client


def test_month_to_date_end_is_exclusive_and_never_future(ce):
    ce.get_cost_and_usage.return_value = {'ResultsByTime': [total('2026-11-01', '2026-11-04', 12)]}
    result = cost.get_current_month_cost(date(2026, 11, 4))
    assert result['amount'] == 12 and result['end_exclusive']
    assert ce.get_cost_and_usage.call_args.kwargs['TimePeriod'] == {'Start': '2026-11-01', 'End': '2026-11-04'}
    ce.reset_mock()
    result = cost.get_current_month_cost(date(2026, 11, 1))
    assert result['amount'] is None and result['status'] == 'not_available'
    ce.get_cost_and_usage.assert_not_called()


@pytest.mark.parametrize('today,start,end', [(date(2026, 1, 4), '2025-10-01', '2026-01-01'),
    (date(2024, 3, 1), '2023-12-01', '2024-03-01'), (date(2026, 11, 30), '2026-08-01', '2026-11-01')])
def test_history_uses_completed_calendar_months(ce, today, start, end):
    cost.get_monthly_trend(3, today)
    assert ce.get_cost_and_usage.call_args.kwargs['TimePeriod'] == {'Start': start, 'End': end}


def test_completed_month_comparison_keeps_signed_actual_delta(ce):
    ce.get_cost_and_usage.return_value = {'ResultsByTime': [total('2026-09-01', '2026-10-01', 100), total('2026-10-01', '2026-11-01', 90)]}
    trend = cost.get_monthly_trend(2, date(2026, 11, 4))
    comparison = cost.detect_cost_anomaly(trend)
    assert comparison['status'] == 'complete' and comparison['percentage'] == -10
    assert not comparison['detected']
    trend[-1]['amount'] = 120
    assert cost.detect_cost_anomaly(trend)['detected'] is True


@pytest.mark.parametrize('change', ['partial', 'missing', 'currency', 'zero', 'negative', 'legacy'])
def test_invalid_or_incomparable_periods_never_look_like_zero_change(ce, change):
    ce.get_cost_and_usage.return_value = {'ResultsByTime': [total('2026-09-01', '2026-10-01', 100), total('2026-10-01', '2026-11-01', 120)]}
    trend = cost.get_monthly_trend(2, date(2026, 11, 4))
    if change == 'partial': trend[-1]['end'] = '2026-10-04'
    if change == 'missing': trend[0]['end'] = '2026-09-30'
    if change == 'currency': trend[-1]['currency'] = 'EUR'
    if change == 'zero': trend[0]['amount'] = 0
    if change == 'negative': trend[0]['amount'] = -1
    if change == 'legacy': trend = [{'amount': 100}, {'amount': 120}]
    result = cost.detect_cost_anomaly(trend)
    assert result['detected'] is None and result['percentage'] is None


def test_failure_no_data_and_reported_zero_are_distinct(ce):
    ce.get_cost_and_usage.side_effect = RuntimeError('private billing data')
    failed = cost.get_current_month_cost(date(2026, 11, 4))
    assert failed['status'] == 'failed' and failed['amount'] is None
    assert 'private' not in str(failed)
    ce.get_cost_and_usage.side_effect = None
    assert cost.get_current_month_cost(date(2026, 11, 4))['amount'] is None
    ce.get_cost_and_usage.return_value = {'ResultsByTime': [total('2026-11-01', '2026-11-04', 0)]}
    zero = cost.get_current_month_cost(date(2026, 11, 4))
    assert zero['status'] == 'complete' and zero['amount'] == 0


def test_service_breakdown_paginates_and_preserves_credits(ce):
    ce.get_cost_and_usage.side_effect = [
        {'ResultsByTime': [group('2026-11-01', '2026-11-04', 'EC2', 10)], 'NextPageToken': 'next'},
        {'ResultsByTime': [group('2026-11-01', '2026-11-04', 'Credits', -2)]}]
    result = cost.get_cost_by_service(date(2026, 11, 4))
    assert [item['amount'] for item in result] == [10, -2]
    assert ce.get_cost_and_usage.call_args.kwargs['NextPageToken'] == 'next'


def test_pagination_failure_and_repeated_tokens_do_not_publish_partial_totals(ce):
    ce.get_cost_and_usage.side_effect = [
        {'ResultsByTime': [group('2026-11-01', '2026-11-04', 'EC2', 10)], 'NextPageToken': 'next'},
        RuntimeError('permission denied')]
    assert cost.get_cost_by_service(date(2026, 11, 4)) == []
    ce.get_cost_and_usage.side_effect = None
    ce.get_cost_and_usage.return_value = {'ResultsByTime': [], 'NextPageToken': 'same'}
    assert cost.get_current_month_cost(date(2026, 11, 4))['status'] == 'failed'


@pytest.mark.parametrize('amount', ['NaN', 'Infinity', 'not-money'])
def test_invalid_money_is_unavailable(ce, amount):
    ce.get_cost_and_usage.return_value = {'ResultsByTime': [total('2026-11-01', '2026-11-04', amount)]}
    assert cost.get_current_month_cost(date(2026, 11, 4))['amount'] is None


def test_missing_history_month_invalidates_comparison(ce):
    ce.get_cost_and_usage.return_value = {'ResultsByTime': [total('2026-10-01', '2026-11-01', 100)]}
    report = cost.get_cost_report(3, date(2026, 11, 4))
    assert report['monthly_trend'] == []
    assert report['coverage']['monthly_trend'] == 'failed'
    assert report['comparison']['percentage'] is None


def test_model_failure_preserves_billing_results(environment, monkeypatch):
    server, _, _, _ = environment
    from services import aws_connection as aws
    identity = SimpleNamespace(identity={'account_id': '111111111111', 'region': 'eu-west-1'})
    monkeypatch.setattr(aws, 'verify_connection', lambda *_: identity)
    report = {'status': 'complete', 'current_month': {'amount': 12}, 'comparison': {'percentage': -10}}
    monkeypatch.setattr(server, 'get_cost_report', lambda **_: report.copy())
    monkeypatch.setattr(server, 'prompt_llm', AsyncMock(side_effect=RuntimeError('private model error')))
    result = asyncio.run(server.get_cost_with_summary(region='eu-west-1'))
    assert result['current_month']['amount'] == 12
    assert result['comparison']['percentage'] == -10
    assert 'summary_error' in result
    assert 'private model error' not in str(result)
    monkeypatch.setattr(server, 'get_cost_report', lambda **_: {'status': 'failed'})
    server.prompt_llm.reset_mock()
    result = asyncio.run(server.get_cost_with_summary(region='eu-west-1'))
    server.prompt_llm.assert_not_called()


# ---------------------------------------------------------------------------
# Phase 3.3: AWS Budgets, Cost Forecast, Breakdowns & Idle-Resource Signals
# ---------------------------------------------------------------------------

def _client_error(code):
    from botocore.exceptions import ClientError
    return ClientError({'Error': {'Code': code, 'Message': 'sensitive billing detail'}}, 'BillingOp')


def test_cost_forecast_parses_bounds_and_marks_estimate(ce):
    ce.get_cost_forecast.return_value = {
        'Total': {'Amount': '45.678', 'Unit': 'USD'},
        'ForecastResultsByTime': [{
            'MeanValue': '45.678',
            'PredictionIntervalLowerBound': '38.10',
            'PredictionIntervalUpperBound': '54.25',
        }],
    }
    res = cost.get_cost_forecast(date(2026, 11, 10), prediction_interval_level=80)
    assert res['status'] == 'complete'
    assert res['amount'] == 45.68
    assert res['currency'] == 'USD'
    assert res['lower_bound'] == 38.1
    assert res['upper_bound'] == 54.25
    assert res['estimated'] is True and res['is_forecast'] is True
    assert 'not invoiced' in res['note']
    assert ce.get_cost_forecast.call_args.kwargs['TimePeriod'] == {'Start': '2026-11-10', 'End': '2026-12-01'}

    ce.get_cost_forecast.side_effect = _client_error('AccessDeniedException')
    denied = cost.get_cost_forecast(date(2026, 11, 10))
    assert denied['status'] == 'unpermitted' and denied['amount'] is None
    assert 'sensitive' not in str(denied)

    ce.get_cost_forecast.side_effect = _client_error('DataUnavailableException')
    unavail = cost.get_cost_forecast(date(2026, 11, 10))
    assert unavail['status'] == 'not_available' and unavail['amount'] is None

    ce.get_cost_forecast.side_effect = None
    ce.get_cost_forecast.return_value = {'Total': {'Amount': 'NaN', 'Unit': 'USD'}}
    invalid = cost.get_cost_forecast(date(2026, 11, 10))
    assert invalid['status'] == 'failed' and invalid['amount'] is None


def test_budgets_status_handles_states_pagination_and_unpermitted(monkeypatch):
    budgets_client = Mock()
    monkeypatch.setattr(
        cost,
        'get_connection',
        lambda: SimpleNamespace(account_id='111111111111', client=lambda name, **kw: budgets_client),
    )
    budgets_client.describe_budgets.side_effect = [
        {
            'Budgets': [
                {
                    'BudgetName': 'sandbox-cap',
                    'BudgetType': 'COST',
                    'TimeUnit': 'MONTHLY',
                    'BudgetLimit': {'Amount': '10', 'Unit': 'USD'},
                    'CalculatedSpend': {
                        'ActualSpend': {'Amount': '12.5', 'Unit': 'USD'},
                        'ForecastedSpend': {'Amount': '15', 'Unit': 'USD'},
                    },
                },
                {
                    'BudgetName': 'dev-warn',
                    'BudgetType': 'COST',
                    'TimeUnit': 'MONTHLY',
                    'BudgetLimit': {'Amount': '100', 'Unit': 'USD'},
                    'CalculatedSpend': {
                        'ActualSpend': {'Amount': '60', 'Unit': 'USD'},
                        'ForecastedSpend': {'Amount': '110', 'Unit': 'USD'},
                    },
                },
            ],
            'NextToken': 'page-2',
        },
        {
            'Budgets': [
                {
                    'BudgetName': 'healthy-budget',
                    'BudgetType': 'COST',
                    'TimeUnit': 'MONTHLY',
                    'BudgetLimit': {'Amount': '50', 'Unit': 'USD'},
                    'CalculatedSpend': {'ActualSpend': {'Amount': '10', 'Unit': 'USD'}},
                }
            ]
        },
    ]
    res = cost.get_budgets_status()
    assert res['status'] == 'complete'
    assert res['exceeded_count'] == 1
    assert res['warning_count'] == 1
    assert [b['name'] for b in res['items']] == ['sandbox-cap', 'dev-warn', 'healthy-budget']
    assert [b['state'] for b in res['items']] == ['exceeded', 'forecast_exceeded', 'ok']
    assert res['items'][0]['actual_percentage'] == 125.0

    # AccessDenied -> unpermitted (never fake empty)
    budgets_client.describe_budgets.side_effect = _client_error('AccessDeniedException')
    denied = cost.get_budgets_status()
    assert denied['status'] == 'unpermitted' and denied['items'] == []
    assert 'sensitive' not in str(denied)

    # NotFoundException -> complete empty
    budgets_client.describe_budgets.side_effect = _client_error('NotFoundException')
    empty = cost.get_budgets_status()
    assert empty['status'] == 'complete' and empty['items'] == []


def test_region_usage_type_and_tag_attribution_breakdowns(ce):
    ce.get_cost_and_usage.return_value = {
        'ResultsByTime': [{
            'TimePeriod': {'Start': '2026-11-01', 'End': '2026-11-10'},
            'Estimated': True,
            'Groups': [
                {'Keys': ['eu-west-1'], 'Metrics': {'UnblendedCost': {'Amount': '18.25', 'Unit': 'USD'}}},
                {'Keys': ['us-east-1'], 'Metrics': {'UnblendedCost': {'Amount': '4.50', 'Unit': 'USD'}}},
            ],
        }]
    }
    by_region = cost.get_cost_by_region(date(2026, 11, 10))
    assert by_region['status'] == 'complete'
    assert [r['region'] for r in by_region['items']] == ['eu-west-1', 'us-east-1']

    ce.get_cost_and_usage.return_value = {
        'ResultsByTime': [{
            'TimePeriod': {'Start': '2026-11-01', 'End': '2026-11-10'},
            'Estimated': True,
            'Groups': [
                {'Keys': ['EUW1-EBS:VolumeUsage.gp3'], 'Metrics': {'UnblendedCost': {'Amount': '6.00', 'Unit': 'USD'}}},
            ],
        }]
    }
    by_usage = cost.get_cost_by_usage_type(date(2026, 11, 10))
    assert by_usage['status'] == 'complete'
    assert by_usage['items'][0]['usage_type'] == 'EUW1-EBS:VolumeUsage.gp3'

    # Tag breakdown strips 'Environment$' prefix and calculates untagged percentage
    ce.get_cost_and_usage.return_value = {
        'ResultsByTime': [{
            'TimePeriod': {'Start': '2026-11-01', 'End': '2026-11-10'},
            'Estimated': True,
            'Groups': [
                {'Keys': ['Environment$prod'], 'Metrics': {'UnblendedCost': {'Amount': '30.00', 'Unit': 'USD'}}},
                {'Keys': ['Environment$'], 'Metrics': {'UnblendedCost': {'Amount': '10.00', 'Unit': 'USD'}}},
            ],
        }]
    }
    by_tag = cost.get_cost_by_tag('Environment', date(2026, 11, 10))
    assert by_tag['status'] == 'complete'
    assert by_tag['tag_key'] == 'Environment'
    assert by_tag['untagged_amount'] == 10.0
    assert by_tag['untagged_percentage'] == 25.0
    assert [t['tag_value'] for t in by_tag['items']] == ['prod', '(untagged)']

    with pytest.raises(ValueError, match='Invalid cost-allocation tag key'):
        cost.get_cost_by_tag('bad\nkey', date(2026, 11, 10))


def test_analyze_idle_resources_correlates_signals_and_preserves_unknown_coverage():
    scan_data = {
        'ec2': {
            'status': 'ok',
            'coverage': 'complete',
            'inventory_complete': True,
            'instances': [
                {'id': 'i-stopped1', 'name': 'old-worker', 'type': 't3.micro', 'state': 'stopped'},
                {'id': 'i-running1', 'name': 'web', 'type': 't3.small', 'state': 'running'},
            ],
        },
        'ebs': {
            'status': 'ok',
            'coverage': 'complete',
            'inventory_complete': True,
            'volumes': [
                {'id': 'vol-att1', 'size_gb': 30, 'volume_type': 'gp3', 'state': 'in-use',
                 'attachments': [{'instance_id': 'i-stopped1'}]},
                {'id': 'vol-att2', 'size_gb': 20, 'volume_type': 'gp3', 'state': 'in-use',
                 'attachments': [{'instance_id': 'i-running1'}]},
                {'id': 'vol-orphan', 'name': 'leftover', 'size_gb': 50, 'volume_type': 'gp3',
                 'state': 'available', 'availability_zone': 'eu-west-1a', 'attachments': []},
            ],
        },
    }
    sg_usage = {
        'status': 'ok',
        'coverage': 'complete',
        'security_groups': [
            {'id': 'sg-default', 'name': 'default'},
            {'id': 'sg-orphan1', 'name': 'old-temp-sg'},
        ],
        'unused_sg_ids': ['sg-default', 'sg-orphan1'],
    }
    res = cost.analyze_idle_resources(scan_data, sg_usage=sg_usage)
    assert res['status'] == 'complete'
    assert res['counts'] == {
        'stopped_ec2_with_ebs': 1,
        'unattached_ebs_volumes': 1,
        'unattached_ebs_total_gb': 50,
        'unattached_security_groups': 1,
    }
    signal_types = [s['signal_type'] for s in res['signals']]
    assert signal_types == ['STOPPED_EC2_WITH_ATTACHED_EBS', 'UNATTACHED_EBS_VOLUME', 'UNATTACHED_SECURITY_GROUP']
    assert 'sg-default' not in res['signals'][2]['details']['sg_ids']

    # Denied/failed scans must stay unknown (None), never 0
    denied = cost.analyze_idle_resources(
        {'ec2': {'status': 'error', 'coverage': 'failed'}, 'ebs': {'status': 'error', 'coverage': 'failed'}},
        sg_usage={'status': 'error', 'coverage': 'failed', 'unused_sg_ids': None},
    )
    assert denied['status'] == 'not_available'
    assert all(v is None for v in denied['counts'].values())
