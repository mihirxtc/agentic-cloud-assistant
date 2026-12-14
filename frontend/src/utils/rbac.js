export const ROLES = ['viewer', 'operator', 'approver', 'admin']

export const ROLE_LEVEL = {
  viewer: 1,
  operator: 2,
  approver: 3,
  admin: 4,
}

export function normalizeRole(role) {
  if (typeof role !== 'string') return ''
  const cleaned = role.trim().toLowerCase()
  return ROLE_LEVEL[cleaned] ? cleaned : ''
}

export function hasRole(session, minRole) {
  const required = normalizeRole(minRole)
  if (!required) return false
  const actual = normalizeRole(session?.role)
  if (!actual) return false
  return ROLE_LEVEL[actual] >= ROLE_LEVEL[required]
}

export function canPropose(session) {
  return hasRole(session, 'operator')
}

export function canApprove(session) {
  return hasRole(session, 'approver')
}

export function canAdmin(session) {
  return hasRole(session, 'admin')
}

export function approvalEligibility(session, execution) {
  if (!canApprove(session)) {
    return {
      allowed: false,
      reason: 'Approver role is required to approve or reject infrastructure changes.',
    }
  }
  const proposer = typeof execution?.proposed_by === 'string' ? execution.proposed_by.trim() : ''
  const current = typeof session?.username === 'string' ? session.username.trim() : ''
  if (session?.require_distinct_approver && proposer && current && proposer.toLowerCase() === current.toLowerCase()) {
    return {
      allowed: false,
      reason: 'Two-person approval is enabled: a different approver must approve this proposal.',
    }
  }
  return { allowed: true, reason: '' }
}

export function oidcErrorMessage(code) {
  const map = {
    oidc_provider_error: 'Your SSO provider returned an authentication error. Try again or contact an administrator.',
    oidc_role_denied: 'Your SSO account is not mapped to an authorized Agentic Cloud Assistant role.',
    oidc_account_disabled: 'Your account is disabled or not provisioned. Contact an administrator.',
    oidc_verification_failed: 'SSO sign-in could not be verified or expired. Please start sign-in again.',
  }
  return map[code] || (code ? 'SSO sign-in failed. Please try again.' : '')
}
