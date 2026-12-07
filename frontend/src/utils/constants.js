export const CHART_COLORS = {
  blue:    '#0070f3',
  success: '#50e3c2',
  warning: '#f5a623',
  error:   '#ff4444',
  muted:   '#555',
}

export const QUICK_REQUESTS = [
  'Private encrypted S3 bucket with versioning and public access block',
  'Private VPC (10.0.0.0/16) with two private subnets',
  'Private VPC with HTTPS (443) security group',
  'RSA-4096 SSH key pair (aws_key_pair + tls_private_key)',
]

export const RESOURCE_TYPES = ['All', 'EC2', 'S3', 'IAM', 'VPC', 'Terraform', 'General']

export const AGENT_STEPS = [
  'Scanning AWS infrastructure…',
  'Classifying security findings…',
  'Generating Terraform fix…',
  'Validating HCL syntax…',
  'Running terraform plan…',
  'Summarising changes for review…',
]

export const TWEAK_DEFAULTS = {
  accent:      '#0070f3',
  panelRadius: 8,
  density:     'regular',
  monoFont:    'JetBrains Mono',
  showScore:   true,
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
