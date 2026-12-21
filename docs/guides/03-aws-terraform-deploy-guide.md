# Triá»ƒn khai AWS thá»§ cÃ´ng

Chá»§ dá»± Ã¡n thá»±c hiá»‡n sau khi duyá»‡t checklist vÃ  xÃ¡c minh giÃ¡, support calendar, region/AZ, budget alert, backup vÃ  retention.

Terraform configures account-wide actual-cost email alerts above $5, $10, and the operator-selected monthly budget limit, deduplicating equal thresholds. Verify the recipient email and acknowledge that billing data can lag; alerts do not stop resources.

Workflow `terraform-validate-ci` checks Terraform changes on PR/push and can also be started manually from GitHub Actions. It has only `contents: read`, initializes the pinned, signature-verified TFLint AWS ruleset, then runs TFLint before formatting/validation/tests. Terraform initializes with `-backend=false`; the workflow does not read remote state or request AWS identity.

The shared TFLint config requires provider default tags `Project` and `Layer`, forbids inline security-group ingress/egress rules, and rejects the deprecated `aws_security_group_rule` resource. Keep security-group rules in standalone ingress/egress resources.

AWS provisioning remains an operator handover. The GitOps renderer takes verified image digests plus the evidence bucket, KMS key, cluster ID, and forensics IRSA role from Terraform outputs and writes them only to a separate generated workspace. LLM and GitHub stay mocked. Mirror all deployed Boutique, Redis, Argo CD, monitoring, orchestrator, Kyverno, and optional cloudflared images to ECR. The worker has no general HTTPS egress. S3 Object Lock uses COMPLIANCE retention with SSE-KMS and exact-version readback; live AWS acceptance has not been performed.

## AWS CLI and Terraform authentication

### CÃ i AWS CLI trÃªn Windows

Lá»—i `aws is not recognized` nghÄ©a lÃ  AWS CLI chÆ°a cÃ i hoáº·c terminal chÆ°a náº¡p PATH má»›i. Má»Ÿ PowerShell vÃ  cÃ i báº£n current-user chÃ­nh thá»©c (khÃ´ng cáº§n quyá»n Administrator):

```powershell
irm https://awscli.amazonaws.com/v2/install.ps1 | iex
```

ÄÃ³ng toÃ n bá»™ PowerShell/VS Code terminal cÅ©, má»Ÿ terminal má»›i, rá»“i xÃ¡c nháº­n:

```powershell
Get-Command aws
aws --version
```

Náº¿u thÃ­ch MSI, táº£i [AWSCLIV2-User.msi](https://awscli.amazonaws.com/AWSCLIV2-User.msi) tá»« AWS vÃ  cháº¡y installer. Báº£n `aws login` cáº§n AWS CLI v2 tá»« `2.32.0` trá»Ÿ lÃªn; AWS ghi hÆ°á»›ng dáº«n chÃ­nh thá»©c trong [Install/update AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html). Náº¿u Ä‘Ã£ cÃ i nhÆ°ng PowerShell váº«n bÃ¡o khÃ´ng tÃ¬m tháº¥y lá»‡nh, má»Ÿ terminal má»›i; náº¿u váº«n lá»—i, kiá»ƒm tra PATH theo [AWS CLI troubleshooting](https://docs.aws.amazon.com/cli/latest/userguide/cli-chap-troubleshooting.html).

**KhÃ´ng cáº§n táº¡o access key dÃ i háº¡n Ä‘á»ƒ cháº¡y Terraform.** DÃ¹ng IAM Identity Center (SSO) vá»›i permission set/operator role Ä‘Æ°á»£c cáº¥p quyá»n phÃ¹ há»£p lÃ  lá»±a chá»n Æ°u tiÃªn; Terraform AWS Provider cÃ³ thá»ƒ Ä‘á»c named profile vÃ  credential process tá»« AWS CLI. Vá»›i Windows PowerShell:

> Náº¿u Console hiá»‡n tooltip â€œIAM Identity Center is not available to your projectâ€ nhÆ° áº£nh ngÆ°á»i dÃ¹ng gá»­i, bá» qua wizard SSO vÃ  lÃ m theo má»¥c **RiÃªng AWS Project nhÆ° trong áº£nh** bÃªn dÆ°á»›i.

Náº¿u wizard Ä‘ang Ä‘á»©ng á»Ÿ `SSO start URL [None]:`, **khÃ´ng nháº­p AWS Console URL hoáº·c tá»± Ä‘oÃ¡n**. Start URL cÃ³ dáº¡ng `https://d-xxxxxxxxxx.awsapps.com/start` hoáº·c URL alias do account admin cáº¥u hÃ¬nh. Láº¥y URL trong AWS Console â†’ tÃ¬m **IAM Identity Center** â†’ **Dashboard** â†’ **Settings summary** â†’ **AWS access portal URL**; hoáº·c dÃ¹ng URL trong email má»i vÃ o Identity Center. Náº¿u chÆ°a cÃ³ má»¥c nÃ y, Identity Center chÆ°a Ä‘Æ°á»£c cáº¥u hÃ¬nh/Ä‘Æ°á»£c cáº¥p quyá»n cho báº¡n. `SSO region` lÃ  region chá»©a IAM Identity Center directory, cÃ³ thá»ƒ khÃ¡c region triá»ƒn khai workload nhÆ° `ap-southeast-2`.

**RiÃªng AWS Project Ä‘ang dÃ¹ng:** IAM Identity Center chÆ°a kháº£ dá»¥ng cho project vÃ  project owner pháº£i báº­t advanced features. KhÃ´ng cáº§n báº­t tÃ­nh nÄƒng Ä‘Ã³ chá»‰ Ä‘á»ƒ Ä‘Äƒng nháº­p CLI; khÃ´ng tá»± táº¡o role hoáº·c tiáº¿p tá»¥c nháº­p SSO URL. Má»Ÿ `https://settings.aws.com` â†’ chá»n project **New Project** (Ä‘ang Active, do Quach Khoa Duc sá»Ÿ há»¯u) â†’ **Create and manage cloud infrastructure** â†’ **Use your AWS credentials with AI coding tools** â†’ lÃ m theo setup vÃ  Ä‘áº·t tÃªn profile CLI, vÃ­ dá»¥ `quantumshield-project`. TÃªn profile CLI nÃ y khÃ´ng Ä‘á»•i tÃªn project AWS. Sau khi profile Ä‘Æ°á»£c táº¡o, Ä‘Äƒng nháº­p vÃ  chá»n Ä‘Ãºng **New Project** trong browser:

```powershell
aws login --profile quantumshield-project
```

Trong browser chá»n Ä‘Ãºng project/session. Credentials cá»§a project dÃ¹ng Ä‘Æ°á»£c cho AWS CLI/SDK vÃ  háº¿t háº¡n sau tá»‘i Ä‘a 12 giá»; láº·p láº¡i `aws login` Ä‘á»ƒ gia háº¡n. Táº¡o profile process riÃªng Ä‘á»ƒ Terraform dÃ¹ng credential cá»§a AWS CLI:

```powershell
aws configure set credential_process 'aws configure export-credentials --profile quantumshield-project --format process' --profile quantumshield
aws configure set region ap-southeast-2 --profile quantumshield
$env:AWS_PROFILE = 'quantumshield'
$env:AWS_REGION = 'ap-southeast-2'
aws sts get-caller-identity --profile quantumshield
```

Project owner má»›i cÃ³ thá»ƒ quyáº¿t Ä‘á»‹nh báº­t advanced features. AWS nÃªu thay Ä‘á»•i nÃ y gá»¡ project spend limit hiá»‡n cÃ³ vÃ  thay báº±ng bá»™ cÃ´ng cá»¥ Billing/Budgets; owner cáº§n xem xÃ©t billing/cost trÆ°á»›c khi kÃ­ch hoáº¡t. [AWS Project CLI credentials](https://docs.aws.amazon.com/accounts/latest/reference/connect-ai-coding-tool.html) Â· [tÃ¡c Ä‘á»™ng cá»§a advanced features](https://docs.aws.amazon.com/accounts/latest/reference/activate-advanced-features.html).

```powershell
aws --version
aws configure sso --profile quantumshield
aws sso login --profile quantumshield
$env:AWS_PROFILE = 'quantumshield'
```

Khi wizard há»i, láº¥y SSO start URL/region tá»« AWS access portal, chá»n Ä‘Ãºng account vÃ  permission set. GÃ¡n `$env:AWS_PROFILE` trong cÃ¹ng terminal cháº¡y Terraform, AWS CLI, publisher vÃ  renderer. AWS CLI SSO cáº¥p temporary credentials vÃ  refresh chÃºng khi phiÃªn cÃ²n há»£p lá»‡.

Náº¿u account cÃ¡ nhÃ¢n chÆ°a báº­t IAM Identity Center, dÃ¹ng má»™t IAM operator identity khÃ´ng pháº£i root vÃ  AWS CLI v2 tá»« 2.32.0 trá»Ÿ lÃªn cÃ³ thá»ƒ Ä‘Äƒng nháº­p browser báº±ng `aws login`; IAM identity cáº§n quyá»n `SignInLocalDevelopmentAccess`. Táº¡o profile process Ä‘á»ƒ Terraform nháº­n temporary credentials tá»« CLI:

```powershell
aws login --profile quantumshield-console
aws configure set credential_process 'aws configure export-credentials --profile quantumshield-console --format process' --profile quantumshield
# Äáº·t Region cho profile sau khi xÃ¡c nháº­n Region á»Ÿ AWS Settings bÃªn dÆ°á»›i.
$env:AWS_PROFILE = 'quantumshield'
```

Náº¿u hiá»‡n chá»‰ Ä‘Äƒng nháº­p Ä‘Æ°á»£c báº±ng root, trÆ°á»›c háº¿t cáº¥u hÃ¬nh IAM Identity Center hoáº·c operator role riÃªng; khÃ´ng táº¡o root access key vÃ  khÃ´ng cháº¡y Terraform vá»›i quyá»n root.

TrÆ°á»›c khi cáº¥u hÃ¬nh, má»Ÿ AWS Settings â†’ View all projects â†’ chá»n **New Project** â†’ Overview â†’ Additional Info â†’ Region vÃ  xÃ¡c nháº­n Region Ä‘Æ°á»£c gÃ¡n cho project. Profile CLI `quantumshield-project`, region Ä‘ang chá»n trong Console hoáº·c áº£nh chá»¥p trÆ°á»›c Ä‘Ã¢y khÃ´ng Ä‘á»§ Ä‘á»ƒ suy ra Region triá»ƒn khai. DÃ¹ng cÃ¹ng Region Ä‘Ã£ xÃ¡c nháº­n cho provider, backend, ECR/EKS, AZ vÃ  add-ons; tra registry account ID vÃ  add-on versions theo Region Ä‘Ã³. VÃ­ dá»¥ dÆ°á»›i Ä‘Ã¢y yÃªu cáº§u báº¡n nháº­p Region Ä‘Ã£ xÃ¡c nháº­n rá»“i má»›i kiá»ƒm tra caller vÃ  AZ:

```powershell
$expectedAccountId = Read-Host 'Expected 12-digit AWS account ID'
if ($expectedAccountId -notmatch '^\\d{12}$') { throw 'Expected account ID must contain exactly 12 digits.' }
$region = Read-Host 'AWS Project Region from AWS Settings > View all projects > New Project > Overview > Additional Info > Region'
if ($region -notmatch '^[a-z]{2}(-gov)?-[a-z]+-[0-9]$') { throw 'Enter the confirmed AWS Project Region.' }
$env:AWS_REGION = $region
aws configure set region $region --profile quantumshield
$identity = aws sts get-caller-identity --region $region --output json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'AWS CLI authentication failed.' }
if ($identity.Account -ne $expectedAccountId) { throw 'AWS caller account does not match the selected account.' }
$accountId = $expectedAccountId
aws ec2 describe-availability-zones --region $region --filters Name=state,Values=available --query 'AvailabilityZones[].ZoneName' --output table
```

Chá»‰ Ä‘Æ°a `$expectedAccountId` cho cÃ¡c script guarded sau khi so sÃ¡nh Ä‘Ãºng account; khÃ´ng paste access token/key vÃ o terminal, file Terraform, `.tfvars`, GitHub Secrets hoáº·c chat. Náº¿u dÃ¹ng `aws login` thay SSO, giá»¯ nguyÃªn bÆ°á»›c profile/caller/region verification.

## Secret prerequisites before Argo sync

The default AWS overlay references six Secrets kept outside Git: `qshield-orchestrator-auth` (`operator-token`, `falco-webhook-secret`, `falco-forwarder-token`), `qshield-mcp-auth` (`k8s-mcp`, `forensics-mcp`, `github-mcp`, `containment-mcp`, `trivy-mcp`), `qshield-approval-key` (`approval-hmac`), `qshield-evidence-key` (`evidence-seed`, `evidence-public-keys.json`), and `quantumshield-grafana-auth` (`admin-password` in namespace `monitoring`), plus `qshield-pqc-tls` (`tls.crt` and `tls.key` in namespace `pqc-edge`). Create the TLS Secret from an operator-approved certificate and private key whose SAN matches the internal DNS name used by clients. Create `pqc-edge` and import the TLS files with the same protected-file, `kubectl create secret tls --dry-run=client | kubectl apply` approach described in the on-prem guide; keep both files outside the checkout and do not commit or print them. The optional `aws-cloudflare` overlay also needs `cloudflare-tunnel-token` (`token` in namespace `boutique`). Create the four QuantumShield service Secrets in `security-ops` and the Grafana Secret in `monitoring` after the EKS cluster is ready and before syncing `quantumshield-aws`. Follow the file-based `kubectl create secret generic --dry-run=client | kubectl apply` procedure in the [on-prem setup guide](02-onprem-setup-guide.md), replacing every context with the explicit `$eksContext`. The monitoring namespace must exist before creating its Secret. Do not commit secret files or values. Each MCP token must be a unique 64-character hex value; the orchestrator fails closed for missing, malformed, or reused MCP credentials.

The optional `qshield-alert-webhook` Secret is not supported by the default AWS network policy: worker egress has no Slack/Discord route. Keep it absent unless an operator-managed egress proxy is configured and reviewed.

## Bootstrap Terraform state trÆ°á»›c khi init

Hai Terraform root khÃ´ng bootstrap backend state cá»§a chÃ­nh chÃºng. Táº¡o trÆ°á»›c má»™t S3 general-purpose state bucket riÃªng, khÃ´ng báº­t Object Lock vÃ  tuyá»‡t Ä‘á»‘i khÃ´ng dÃ¹ng evidence/WORM bucket lÃ m state. Vá»›i demo cÃ¹ng má»™t AWS project, dÃ¹ng versioning, Block Public Access vÃ  SSE-S3: S3 tá»± mÃ£ hÃ³a SSE-S3 máº·c Ä‘á»‹nh, cÃ²n SSE-KMS chá»‰ cáº§n khi policy yÃªu cáº§u quyá»n quáº£n lÃ½ key riÃªng. Backend config khÃ´ng chá»©a credential; giá»¯ hai file ngoÃ i repository, má»—i root cÃ³ má»™t state key riÃªng. GÃ¡n profile/Region Ä‘Ã£ xÃ¡c nháº­n trÆ°á»›c khi cháº¡y lá»‡nh:

```powershell
$profile = 'quantumshield-project'
$region = 'ap-southeast-2'
$accountId = '310649434686'
$env:AWS_PROFILE = $profile
$env:AWS_REGION = $region
$env:AWS_DEFAULT_REGION = $region
$identity = aws sts get-caller-identity --profile $profile --region $region --output json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'AWS profile is not authenticated; rerun aws login and verify again.' }
if ($identity.Account -ne $accountId) { throw 'Active AWS project does not match the expected project; do not create the state bucket.' }

# Random suffix makes a globally unique S3 name likely; if AWS reports
# BucketAlreadyExists, generate a new suffix and retry with the new name.
$suffix = [guid]::NewGuid().ToString('N').Substring(0, 10)
$stateBucket = "qs-tfstate-$accountId-$region-$suffix"
$createBucket = aws s3api create-bucket --profile $profile --region $region --bucket $stateBucket --create-bucket-configuration "LocationConstraint=$region" --output json
if ($LASTEXITCODE -ne 0) { throw 'State bucket creation failed; do not continue to terraform init.' }

aws s3api put-public-access-block --profile $profile --region $region --bucket $stateBucket --public-access-block-configuration 'BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true'
if ($LASTEXITCODE -ne 0) { throw 'Could not enable all S3 Block Public Access controls.' }

aws s3api put-bucket-versioning --profile $profile --region $region --bucket $stateBucket --versioning-configuration Status=Enabled
if ($LASTEXITCODE -ne 0) { throw 'Could not enable versioning on the Terraform state bucket.' }

$encryptionConfigPath = Join-Path $env:TEMP "qshield-state-encryption-$suffix.json"
@'
{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}
'@ | Set-Content -LiteralPath $encryptionConfigPath -Encoding ascii
aws s3api put-bucket-encryption --profile $profile --region $region --bucket $stateBucket --server-side-encryption-configuration "file://$encryptionConfigPath"
$encryptionExitCode = $LASTEXITCODE
Remove-Item -LiteralPath $encryptionConfigPath -Force
if ($encryptionExitCode -ne 0) { throw 'Could not configure SSE-S3 on the Terraform state bucket.' }

$versioning = aws s3api get-bucket-versioning --profile $profile --region $region --bucket $stateBucket --query Status --output text
$encryption = aws s3api get-bucket-encryption --profile $profile --region $region --bucket $stateBucket --query 'ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault.SSEAlgorithm' --output text
$publicBlock = aws s3api get-public-access-block --profile $profile --region $region --bucket $stateBucket --query PublicAccessBlockConfiguration --output json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $versioning -ne 'Enabled' -or $encryption -ne 'AES256' -or
    !$publicBlock.BlockPublicAcls -or !$publicBlock.IgnorePublicAcls -or !$publicBlock.BlockPublicPolicy -or !$publicBlock.RestrictPublicBuckets) {
    throw 'State bucket verification failed; stop before terraform init.'
}
Write-Output "Verified state bucket: $stateBucket ($region), versioning on, SSE-S3, public access blocked."

$backendDir = Join-Path $env:LOCALAPPDATA 'QuantumShield\terraform-backend'
New-Item -ItemType Directory -Path $backendDir -Force | Out-Null
$foundationBackend = Join-Path $backendDir '01-persistent.hcl'
$eksBackend = Join-Path $backendDir '02-ephemeral-eks.hcl'
@"
bucket       = "$stateBucket"
key          = "quantumshield/01-persistent/terraform.tfstate"
region       = "$region"
encrypt      = true
use_lockfile = true
"@ | Set-Content -LiteralPath $foundationBackend -Encoding ascii
@"
bucket       = "$stateBucket"
key          = "quantumshield/02-ephemeral-eks/terraform.tfstate"
region       = "$region"
encrypt      = true
use_lockfile = true
"@ | Set-Content -LiteralPath $eksBackend -Encoding ascii
```

State bucket váº«n tÃ­nh phÃ­ storage/request; versioning giá»¯ cÃ¡c phiÃªn báº£n state cÅ© Ä‘á»ƒ khÃ´i phá»¥c. SSE-S3 trÃ¡nh viá»‡c táº¡o thÃªm customer-managed KMS key cho state. Náº¿u security policy báº¯t buá»™c SSE-KMS, thay cáº¥u hÃ¬nh bucket/backend báº±ng KMS key ARN cÃ¹ng Region, cáº¥p Ä‘Ãºng `kms:Encrypt`, `kms:Decrypt`, `kms:GenerateDataKey`, vÃ  tÃ­nh phÃ­ key/API; khÃ´ng dÃ¹ng alias mÆ¡ há»“ cho cross-account. Terraform backend cáº§n `s3:ListBucket` giá»›i háº¡n prefix, `s3:GetObject`/`s3:PutObject` trÃªn tá»«ng state object vÃ  `s3:GetObject`/`s3:PutObject`/`s3:DeleteObject` trÃªn tá»«ng `.tflock`. KhÃ´ng báº­t lifecycle expiration cho state versions trÆ°á»›c khi cÃ³ chÃ­nh sÃ¡ch recovery Ä‘Æ°á»£c duyá»‡t. KhÃ´ng Ä‘Æ°a state, backend config, plan hoáº·c credential vÃ o Git/artifact.

Khá»Ÿi táº¡o remote backend chá»‰ sau khi ba kiá»ƒm tra versioning/SSE-S3/Block Public Access á»Ÿ trÃªn Ä‘á»u pass. Lá»‡nh `init` táº£i provider vÃ  cáº¥u hÃ¬nh remote state, chÆ°a táº¡o EKS hay evidence bucket:

```powershell
$foundationBackend = Read-Host 'Path to protected foundation backend config'
$eksBackend = Read-Host 'Path to protected EKS backend config'
terraform -chdir=terraform/aws/01-persistent init "-backend-config=$foundationBackend" -lockfile=readonly
if ($LASTEXITCODE -ne 0) { throw 'Persistent root initialization failed; do not plan.' }
terraform -chdir=terraform/aws/02-ephemeral-eks init "-backend-config=$eksBackend" -lockfile=readonly
if ($LASTEXITCODE -ne 0) { throw 'EKS root initialization failed; stop and fix its backend/provider error.' }
```

Náº¿u backend bucket chÆ°a tá»“n táº¡i, dá»«ng trÆ°á»›c `init`; khÃ´ng chuyá»ƒn hai root nÃ y sang local state. S3 backend yÃªu cáº§u bucket táº¡o sáºµn; HashiCorp khuyáº¿n nghá»‹ versioning vÃ  há»— trá»£ `use_lockfile` cho state locking ([S3 backend](https://developer.hashicorp.com/terraform/language/backend/s3)).

1. Táº¡o `terraform/aws/01-persistent/terraform.tfvars` cá»¥c bá»™, khÃ´ng commit. DÃ²ng 30 ngÃ y chá»‰ lÃ  vÃ­ dá»¥ thá»­ nghiá»‡m; xin project owner duyá»‡t retention trÆ°á»›c khi Ä‘iá»n hoáº·c plan. Táº¡o suffix khÃ¡c vá»›i state bucket suffix Ä‘á»ƒ sinh evidence bucket riÃªng:

   ```powershell
   $evidenceSuffix = [guid]::NewGuid().ToString('N').Substring(0, 10)
   $evidenceBucket = "qs-evidence-$accountId-$region-$evidenceSuffix"
   Write-Output $evidenceBucket
   ```

   Äiá»n `terraform.tfvars` báº±ng tÃªn vá»«a in vÃ  cÃ¡c input riÃªng cá»§a project:

   ```hcl
   region                        = "ap-southeast-2"
   eks_addon_registry_account_id = "602401143452"
   name                          = "quantumshield"
   bucket_name                   = "qs-evidence-310649434686-ap-southeast-2-<new-random-suffix>"
   retention_days                = 30 # demo example only; owner must approve before use
   availability_zones            = ["ap-southeast-2a", "ap-southeast-2b"]
   github_repository             = "Tuananh165-art/QuantumShield"
   github_owner_id               = "<numeric-owner-id-from-GitHub>"
   github_repository_id          = "<numeric-repository-id-from-GitHub>"
   github_branch                 = "main"
   monthly_budget_usd            = 10 # example alert budget, not a hard spending cap
   budget_email                  = "<your-alert-email>"
   ```

   Replace the GitHub IDs with values returned by `gh api repos/Tuananh165-art/QuantumShield --jq '{owner_id:.owner.id, repository_id:.id}'`. Confirm this is the exact GitHub repository you will use. The `10` budget is only an example and sends alerts; it does not stop AWS resources. `retention_days = 30` is also only an example: S3 COMPLIANCE versions cannot be deleted or have their retention shortened before expiry, even by root; owner must explicitly approve the period first. [S3 Object Lock compliance mode](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html#object-lock-retention-modes)

   After applying the persistent root, add these repository-level Actions **variables** (not secrets) under Settings ? Secrets and variables ? Actions. The workflow runs only when repository and branch match these values:

   - `QS_AWS_GITHUB_REPOSITORY`: exact `OWNER/REPOSITORY`.
   - `QS_AWS_GITHUB_BRANCH`: the `github_branch` Terraform value; protect this branch.
   - `QS_AWS_INSPECT_ROLE_ARN`: `terraform -chdir=terraform/aws/01-persistent output -raw github_inspect_role_arn`.
   - `QS_AWS_REGION`, `QS_AWS_ACCOUNT_ID`, `QS_EVIDENCE_BUCKET`, `QS_EVIDENCE_KMS_KEY_ARN`, and `QS_EVIDENCE_RETENTION_DAYS`: the exact persistent-root values/outputs.

   Dispatch `quantumshield-aws-foundation-audit.yaml` manually on that branch to check bucket versioning, Object Lock COMPLIANCE days and SSE-KMS. The role can read only those three bucket configurations; the workflow has no AWS write permission and is not triggered by pull requests. GitHub repositories created after 2026-07-15 or renamed/transferred later use immutable subject claims by default; see [GitHub's OIDC reference](https://docs.github.com/en/actions/reference/security/oidc).

   XÃ¡c minh hai AZ thá»±c sá»± kháº£ dá»¥ng trong account/region. `terraform/aws/02-ephemeral-eks/terraform.tfvars.json` Ä‘Æ°á»£c táº¡o sau khi persistent root Ä‘Ã£ apply vÃ  output `foundation` tá»“n táº¡i; hÆ°á»›ng dáº«n táº¡o file nÃ y náº±m á»Ÿ bÆ°á»›c 5. `.gitignore` bá» qua cáº£ hai Ä‘á»‹nh dáº¡ng tfvars.
2. Sau khi Ä‘iá»n má»i giÃ¡ trá»‹ tháº­t vÃ  Ä‘Æ°á»£c owner cháº¥p thuáº­n `retention_days`, cháº¡y validation vÃ  táº¡o plan cho persistent layer. Plan chá»‰ Ä‘á»c AWS/state Ä‘á»ƒ tÃ­nh thay Ä‘á»•i, khÃ´ng provision resource; lÆ°u plan ngoÃ i checkout vÃ¬ plan cÃ³ thá»ƒ chá»©a dá»¯ liá»‡u nháº¡y cáº£m:

   ```powershell
   $planDir = Join-Path $env:LOCALAPPDATA 'QuantumShield\terraform-plans'
   New-Item -ItemType Directory -Path $planDir -Force | Out-Null
   # Keep the saved-plan filename extensionless for Windows PowerShell native argument parsing.
   $foundationPlan = Join-Path $planDir '01-persistent-plan'
   terraform -chdir=terraform/aws/01-persistent fmt -check
   if ($LASTEXITCODE -ne 0) { throw 'Persistent Terraform formatting check failed.' }
   terraform -chdir=terraform/aws/01-persistent validate -no-color
   if ($LASTEXITCODE -ne 0) { throw 'Persistent Terraform validation failed.' }
   # Terraform automatically loads terraform.tfvars from this root; avoid passing its dotted filename as a native CLI argument.
   terraform -chdir=terraform/aws/01-persistent plan "-out=$foundationPlan"
   if ($LASTEXITCODE -ne 0) { throw 'Persistent Terraform plan failed; do not apply.' }
   terraform -chdir=terraform/aws/01-persistent show -no-color $foundationPlan
   ```

   Review the whole rendered plan. Confirm project `310649434686`, region `ap-southeast-2`, exactly two selected AZs, evidence bucket name/retention, account budget, ECR repository count and IAM/OIDC changes. A budget sends alerts; it does not stop spending. If any value or action is unexpected, stop and edit tfvars/config, then create and review a new plan. Do not run `apply` until the project owner approves this exact plan and the cost/spend-limit review is complete. The next `apply`â€”when authorizedâ€”must use the saved plan path, not silently make a fresh plan.

   EKS add-on versions do not affect this persistent-root plan. Query them before preparing the EKS tfvars, close to the EKS plan, so the chosen releases are current. The current Terraform source pins Kubernetes `1.35`, which remains in standard support through **2027-03-27**; AWS currently lists `1.37` as its latest available version and recommends creating clusters on the latest supported version. If you keep the repository's tested `1.35` configuration, schedule an upgrade before that date. If you choose `1.37`, first update and validate the Terraform cluster version, add-on pins and application compatibility together, then plan. Query compatibility in the confirmed region for the version actually configured; do not treat the EBS CSI minimum as a recommendation. [EKS version lifecycle](https://docs.aws.amazon.com/eks/latest/userguide/kubernetes-versions.html)

   ```powershell
   $profile = 'quantumshield-project'
   $region = 'ap-southeast-2'
   foreach ($addon in @('vpc-cni', 'kube-proxy', 'coredns', 'aws-ebs-csi-driver')) {
     aws eks describe-addon-versions --profile $profile --region $region --kubernetes-version 1.35 --addon-name $addon --output json
     if ($LASTEXITCODE -ne 0) { throw "Could not query compatible versions for $addon." }
   }
   ```

   Chá»n version tÆ°Æ¡ng thÃ­ch vá»›i Kubernetes `1.35`, ghi bá»‘n giÃ¡ trá»‹ chÃ­nh xÃ¡c vÃ o `addon_versions`, rá»“i lÆ°u output Ä‘Ã£ rÃ  soÃ¡t trong há»“ sÆ¡ handover. Vá»›i `vpc-cni`, Ä‘Ã¡p á»©ng validation hiá»‡n cÃ³ cho NetworkPolicy; vá»›i EBS CSI Ä‘Ã¡p á»©ng yÃªu cáº§u tagging trong Terraform. Tra cá»©u trÃªn chá»‰ Ä‘á»c, khÃ´ng thay Ä‘á»•i AWS. Cháº¡y láº¡i ngay trÆ°á»›c EKS plan náº¿u Ä‘Ã£ qua thá»i gian hoáº·c AWS phÃ¡t hÃ nh addon má»›i.
3. Chá»§ dá»± Ã¡n tá»± quyáº¿t Ä‘á»‹nh apply persistent layer má»™t láº§n vÃ  kiá»ƒm tra bucket lock.
4. Láº¥y outputs `microservice_repository_urls`, `monitoring_repository_urls`, `tunnel_repository_urls`, `kyverno_repository_urls`, `argocd_repository_url` vÃ  `orchestrator_repository_url`. CÃ i Cosign bÃªn cáº¡nh Terraform, AWS CLI, Docker with Buildx, Skaffold, Helm vÃ  Git mÃ  publisher yÃªu cáº§u; Ä‘Äƒng nháº­p Docker báº±ng AWS CLI credential chain. VÃ­ dá»¥ PowerShell tá»« root repo:

   ```powershell
   $region = $env:AWS_REGION
   if ([string]::IsNullOrWhiteSpace($region)) { throw 'Set AWS_REGION to the region selected in the authentication step.' }
   $accountId = $expectedAccountId
   $publishReportPath = Join-Path $env:TEMP ("qshield-ecr-publish-" + [guid]::NewGuid().ToString('N') + '.json')
   .\scripts\publish-aws-ecr-images.ps1 -Region $region -ExpectedAccountId $accountId -Publish -OutputPath $publishReportPath
   if ($LASTEXITCODE -ne 0) { throw 'ECR publishing and scan gate failed.' }
   $release = Get-Content -LiteralPath $publishReportPath -Raw | ConvertFrom-Json
   $releaseTag = $release.tag
   ```

The publisher verifies the 23 image repositories and the expected AWS caller account before publishing: ten Boutique/Redis images, two monitoring images, one orchestrator, one Argo CD image, one cloudflared image, seven Kyverno images, and the pinned PQC NGINX gateway. It builds the nine deployed Boutique services, Redis, and Grafana from pinned official images with Alpine runtime package upgrades, plus a minimal Prometheus runtime derived from the pinned v3.17.0 binary with no BusyBox applets, and the existing `kustomize/components/pqc-nginx` image for linux/amd64. Skaffold artifact caching is disabled for release publication; Prometheus uses a separate Buildx command with provenance disabled so ECR basic scanning receives a single-platform image manifest. It mirrors cloudflared from its pinned upstream digest, verifies each Kyverno v1.20.0 image with the upstream keyless Cosign identity before copying its verified digest, and builds the orchestrator for linux/amd64 with Python 3.14.11 in the build stage and a digest-pinned distroless Debian 13 runtime, copying only the Python installation and application files into the final image. The six AI/MCP deployments invoke Python directly; the API launcher sets `umask 077` without requiring a shell. This keeps Perl and `util-linux` out of the runtime image, since ECR Basic Scanning flagged the pinned Debian versions in the original slim image and the selected Debian mirror did not yet offer patched packages. It verifies Argo CD v3.6.7 with the official keyless Cosign workflow identity and records the linux/amd64 digest from that signed index for a later ECR copy. It downloads Kyverno chart 3.10.0 only from its pinned official GitHub release URL, checks the package SHA-256 and chart metadata, then renders the chart with the migration, background, and cleanup controllers disabled; the current policy bundle contains admission `ValidatingPolicy` resources and does not use those optional components. The pinned official Trivy 0.61.1 linux/amd64 image scans that exact rendered configuration from a read-only mount before any ECR write. The chart gate permits only the exact upstream `AVD-KSV-0114` finding on `ClusterRole kyverno:admission-controller:core`, whose webhook write access Kyverno uses to register policy admission webhooks; the scan is parsed as JSON and every other HIGH/CRITICAL finding still fails. This exception does not suppress the finding from reports and must be reviewed when the Kyverno chart version changes. Only after the chart passes this scoped gate does the publisher push and round-trip the chart and build the package-updated derivative from the Cosign-verified Argo CD digest and publish it to ECR. ExistingTag mode re-verifies the Argo CD signature and manifest digest plus the chart package and rendered-manifest scan. Image scan-on-push rejects HIGH/CRITICAL findings for each deployed linux/amd64 image manifest across all 23 repositories; the final output separately records the platform manifest scan digest and the top-level image digest used by Kubernetes. The Helm chart artifact uses the separate rendered configuration scan because ECR image scanning does not scan Helm OCI artifacts. A unique immutable qs-* tag makes image scans resumable with -ExistingTag. The publisher returns destination repository@sha256 references and verified upstream source digests; it does not edit or sync Kubernetes manifests.
The publisher requires Helm, Terraform, AWS CLI, Docker with Buildx, and Cosign; publish mode additionally requires Skaffold and Git. Trivy runs from the publisher's digest-pinned Docker image, so a host Trivy executable is not required. The ECR token is written only to owner-restricted temporary Docker and Helm auth files and removed by the publisher; it avoids the Windows Credential Manager size limit for ECR tokens and is never committed to the repository. Install Helm 3 on the operator workstation and do not add an ECR token to repository files.
Worker IAM is scoped to read-only EC2 discovery in the selected region, the exact EKS cluster ARN, image pulls from the 23 immutable project ECR image repositories in `foundation.image_repository_arns`, and pull-only access to the AWS EKS image registry account for that region. A separate Argo IRSA role can read only the Kyverno chart repository and get an ECR auth token for the selected region. Set `eks_addon_registry_account_id` to the account shown for the selected region in the [AWS EKS add-on image registry table](https://docs.aws.amazon.com/eks/latest/userguide/add-ons-images.html); the persistent root requires this value explicitly and validates its 12-digit format. Pass the complete `foundation` object from the persistent root into the ephemeral root.
The operator identity running the publisher and renderer needs image push/pull/describe permissions on the 23 image repositories and Helm chart pull/push/describe permissions on `quantumshield/kyverno`. The renderer uses `sts:GetCallerIdentity`, `ecr:DescribeImages`, and `ecr:DescribeImageScanFindings` as read-only checks; scope the ECR reads to those 23 image repositories. `ecr:GetAuthorizationToken` is region-scoped and uses `Resource = "*"`. Keep these operator permissions separate from the runtime IRSA role.

5. Táº¡o `terraform/aws/02-ephemeral-eks/terraform.tfvars.json` sau persistent apply. Lá»‡nh dÆ°á»›i Ä‘Ã¢y láº¥y Ä‘Ãºng `foundation` object tá»« remote state, há»i operator role Ä‘Ã£ chuáº©n bá»‹ vÃ  bá»‘n add-on release Ä‘Ã£ tra á»Ÿ bÆ°á»›c 2, rá»“i tá»« chá»‘i ghi Ä‘Ã¨ file sáºµn cÃ³:

   ```powershell
   $foundationJson = terraform -chdir=terraform/aws/01-persistent output -json foundation
   if ($LASTEXITCODE -ne 0) { throw 'Could not read the persistent foundation output.' }
   $foundation = $foundationJson | ConvertFrom-Json
   $operatorRoleArn = Read-Host 'Existing operator IAM role ARN for EKS access'
   $addonVersions = [ordered]@{
     vpc_cni    = Read-Host 'Exact VPC CNI add-on version'
     kube_proxy = Read-Host 'Exact kube-proxy add-on version'
     coredns    = Read-Host 'Exact CoreDNS add-on version'
     ebs_csi    = Read-Host 'Exact EBS CSI add-on version'
   }
   $eksVars = [ordered]@{
     foundation = $foundation
     operator_role_arn = $operatorRoleArn
     addon_versions = $addonVersions
     general_https_egress_cidrs = @()
     cloudflare_tunnel_egress_enabled = $false
   }
   $eksVarsPath = Join-Path (Get-Location) 'terraform/aws/02-ephemeral-eks/terraform.tfvars.json'
   if (Test-Path -LiteralPath $eksVarsPath) { throw "Refusing to overwrite $eksVarsPath; review it manually." }
   $eksVarsJson = ConvertTo-Json -InputObject $eksVars -Depth 20
   [IO.File]::WriteAllText($eksVarsPath, $eksVarsJson, [Text.UTF8Encoding]::new($false))
   ```

   CÃ¡c giÃ¡ trá»‹ máº·c Ä‘á»‹nh giá»¯ public endpoint vÃ  general worker HTTPS egress táº¯t; chá»‰ thÃªm `operator_private_sg_id` hoáº·c `operator_public_ipv4` sau khi Ä‘Ã£ xem xÃ©t Ä‘Æ°á»ng truy cáº­p cáº§n thiáº¿t. Terraform root ephemeral EKS quáº£n lÃ½ log group control-plane `/aws/eks/<cluster-name>/cluster` vá»›i retention 30 ngÃ y vÃ  xÃ³a group khi destroy root ephemeral; AWS cÃ³ thá»ƒ táº¡o láº¡i group trong khi xá»­ lÃ½ cÃ¡c log Ä‘ang gá»­i. Incident evidence dÃ i háº¡n váº«n náº±m trong S3 Object Lock persistent. Náº¿u adopt EKS cluster Ä‘Ã£ tá»“n táº¡i, láº¥y cluster name tá»« `foundation.name`, rá»“i import group trÆ°á»›c plan Ä‘á»ƒ Terraform khÃ´ng cá»‘ táº¡o láº¡i tÃªn Ä‘Ã£ cÃ³:

   For an earlier deployment whose persistent Terraform state still tracks this log group, use that root's configured backend to detach the resource before planning again. `terraform state rm` removes the state binding without deleting the AWS log group. Import the existing group into the ephemeral root below. Run the detach command only if that address exists in the persistent state.

   ```powershell
   terraform -chdir=terraform/aws/01-persistent state list | Select-String -SimpleMatch aws_cloudwatch_log_group.control_plane
   terraform -chdir=terraform/aws/01-persistent state rm aws_cloudwatch_log_group.control_plane
   ```

   ```powershell
   $clusterName = $foundation.name
   terraform -chdir=terraform/aws/02-ephemeral-eks import -var-file=terraform.tfvars.json aws_cloudwatch_log_group.control_plane "/aws/eks/$clusterName/cluster"
   ```

   Sau khi cluster Ä‘Æ°á»£c táº¡o, táº¡o context cÃ³ tÃªn riÃªng Ä‘á»ƒ cÃ¡c lá»‡nh handover luÃ´n chá»‰ rÃµ Ä‘Ã­ch:

   ```powershell
   $clusterName = terraform -chdir=terraform/aws/02-ephemeral-eks output -raw cluster_name
   aws eks update-kubeconfig --region $region --name $clusterName --alias "quantumshield-eks-$clusterName"
   $eksContext = "quantumshield-eks-$clusterName"
   kubectl --context $eksContext cluster-info
   ```

   Vá»›i lifecycle váº­n hÃ nh cÃ³ confirmation vÃ  kiá»ƒm tra caller/context, dÃ¹ng [FinOps start/stop playbook](04-finops-start-stop-playbook.md) Ä‘á»ƒ táº¡o plan EKS vÃ  teardown lá»›p ephemeral. Playbook khÃ´ng thay tháº¿ cÃ¡c bÆ°á»›c mirror image, cáº¥u hÃ¬nh secret, CNI strict-mode, Argo sync hoáº·c kiá»ƒm chá»©ng live trong guide nÃ y.

   XÃ¡c nháº­n endpoint/context thuá»™c Ä‘Ãºng cluster trÆ°á»›c má»i lá»‡nh ghi. Root nÃ y táº¡o Interface VPC Endpoints cho S3, STS, EC2, ECR API, ECR Docker vÃ  EKS trÃªn tá»«ng worker subnet; worker SG chá»‰ cho peer, private endpoint vÃ  TCP/443 tá»›i cluster security group Ä‘á»ƒ kubelet Ä‘Äƒng kÃ½/gá»i Kubernetes API. General internet TCP/443 egress bá»‹ táº¯t. Náº¿u bootstrap hoáº·c Argo CD GitOps source cÃ²n cáº§n HTTPS public, chá»‰ thÃªm CIDR IPv4 public canonical cÃ³ prefix `/24` hoáº·c háº¹p hÆ¡n vÃ o `general_https_egress_cidrs`; Terraform tá»« chá»‘i cÃ¡c dáº£i private/shared/special-use Ä‘Æ°á»£c liá»‡t kÃª trong IANA registry. Mirror source ná»™i bá»™ rá»“i plan/apply láº¡i vá»›i táº­p CIDR rá»—ng Ä‘á»ƒ xÃ³a rule internet. S3 Ä‘áº·t `private_dns_only_for_inbound_resolver_endpoint=false` Ä‘á»ƒ request trong VPC resolve tá»›i ENI riÃªng. Mirror vÃ  xÃ¡c minh scan má»i workload image trÆ°á»›c khi táº¡o workload.
   `addon_versions.vpc_cni` pháº£i tá»« `v1.21.0-eksbuild.*` trá»Ÿ lÃªn Ä‘á»ƒ há»— trá»£ Kubernetes NetworkPolicy; Terraform tá»« chá»‘i báº£n tháº¥p hÆ¡n. Operator váº«n pháº£i chá»n exact add-on versions tÆ°Æ¡ng thÃ­ch EKS 1.35 vÃ  region má»¥c tiÃªu.

   Terraform ghim EKS Service CIDR thÃ nh `10.96.0.0/12`, vÃ¬ security-ops NetworkPolicy cho phÃ©p Kubernetes API Service táº¡i `10.96.0.1:443`. KhÃ´ng Ä‘á»•i riÃªng CIDR nÃ y náº¿u chÆ°a cáº­p nháº­t Ä‘á»“ng bá»™ policy egress.
   ChÆ°a báº­t strict mode á»Ÿ bÆ°á»›c nÃ y. TrÆ°á»›c khi sync workload, hoÃ n táº¥t bÆ°á»›c 6 Ä‘á»ƒ render endpoint IP vÃ  Ã¡p dá»¥ng policy egress cá»§a CoreDNS, EBS CSI, Argo CD vÃ  Kyverno; strict mode cÃ³ thá»ƒ lÃ m Pod khÃ´ng hoáº¡t Ä‘á»™ng náº¿u thiáº¿u policy DNS/egress.

6. Sau khi endpoint cÃ³ trong state, cháº¡y `scripts/render-aws-forensics-egress.ps1`. Script Ä‘á»c Terraform output, dÃ¹ng AWS CLI `describe-network-interfaces` trong region Ä‘Ã£ chá»n Ä‘á»ƒ phÃ¢n giáº£i ENI private IP, rá»“i render policy cho forensics MCP (S3/STS) vÃ  EBS CSI controller (EC2/STS) theo Ä‘Ãºng endpoint IP `/32`; DNS chá»‰ tá»›i CoreDNS vÃ  API chá»‰ tá»›i `10.96.0.1:443`. Review cÃ¡c file policy vÃ  Ã¡p dá»¥ng chÃºng trÆ°á»›c khi báº­t strict mode:

   ```powershell
   .\scripts\render-aws-forensics-egress.ps1
   kubectl --context $eksContext apply -f argocd/bootstrap/argocd-namespace.yaml -f argocd/apps/00-system-namespaces.yaml
   kubectl --context $eksContext apply -f kustomize/overlays/aws/coredns-upstream-egress.yaml -f kustomize/overlays/aws/ebs-csi-egress.yaml -f kustomize/overlays/aws/forensics-s3-egress.yaml
   kubectl --context $eksContext get networkpolicy -n kube-system coredns-upstream-egress ebs-csi-egress
   kubectl --context $eksContext get networkpolicy -n security-ops forensics-s3-egress
   kubectl --context $eksContext apply -f argocd/apps/01-argocd-egress.yaml -f argocd/apps/02-kyverno-egress.yaml
   kubectl --context $eksContext get networkpolicy -n argocd argocd-egress
   kubectl --context $eksContext get networkpolicy -n kyverno kyverno-egress
   ```

   Policy Argo CD cho phÃ©p HTTPS egress; worker security group váº«n giá»›i háº¡n Ä‘Ã­ch theo `general_https_egress_cidrs`, nÃªn mirror Git repository ná»™i bá»™ hoáº·c cáº¥p allowlist CIDR Ä‘Ã£ review trÆ°á»›c khi Argo sync. Kyverno chart láº¥y tá»« ECR OCI. Cháº¡y láº¡i renderer vÃ  Ã¡p dá»¥ng policies sau khi thay endpoint/subnet. Cho tá»›i khi renderer cháº¡y vÃ  policies Ä‘Æ°á»£c sync, egress HTTPS cá»§a cÃ¡c controller bá»‹ cháº·n vÃ  AWS WORM chÆ°a hoáº¡t Ä‘á»™ng.

   Sau khi policies há»‡ thá»‘ng Ä‘Ã£ Ä‘Æ°á»£c Ã¡p dá»¥ng, preflight account/region/endpoint, tráº¡ng thÃ¡i add-on vÃ  so sÃ¡nh tá»«ng policy vá»›i manifest trÃªn cluster trÆ°á»›c khi báº­t cháº¿ Ä‘á»™ fail-closed. Lá»‡nh preflight chá»‰ dÃ¹ng `kubectl diff` (server-side dry-run, khÃ´ng lÆ°u thay Ä‘á»•i); dÃ¹ng Ä‘Ãºng account ID Ä‘Ã£ xÃ¡c nháº­n á»Ÿ bÆ°á»›c 4:

   ```powershell
   .\scripts\check-aws-cni-strict.ps1 -ClusterName $clusterName -Context $eksContext -Region $region -ExpectedAccountId $accountId -PreflightOnly
   ```

   `kubectl diff` tráº£ khÃ¡c biá»‡t náº¿u policy hoáº·c namespace cÃ²n thiáº¿u/lá»‡ch, vÃ  lá»—i náº¿u API server tá»« chá»‘i dry-run. Operator cáº§n quyá»n Ä‘á»c vÃ  quyá»n PATCH/CREATE/UPDATE dry-run trÃªn cÃ¡c manifest nÃ y. Chá»‰ khi preflight PASS má»›i Ä‘áº·t `NETWORK_POLICY_ENFORCING_MODE=strict`, Ä‘á»£i DaemonSet rollout rá»“i cháº¡y verifier Ä‘áº§y Ä‘á»§. `set-aws-cni-strict.ps1` thá»±c hiá»‡n lá»‡nh `kubectl --context $eksContext -n kube-system set env daemonset/aws-node --containers=aws-node NETWORK_POLICY_ENFORCING_MODE=strict` sau khi tá»± cháº¡y láº¡i preflight, rá»“i chá» `rollout status daemonset/aws-node`; khÃ´ng cáº§n cháº¡y lá»‡nh Ä‘Ã³ riÃªng:

   ```powershell
   .\scripts\set-aws-cni-strict.ps1 -ClusterName $clusterName -Context $eksContext -Region $region -ExpectedAccountId $accountId
   ```

   Verifier kiá»ƒm tra caller account/region, endpoint context khá»›p chÃ­nh xÃ¡c EKS cluster, add-on `ACTIVE` á»Ÿ phiÃªn báº£n tá»‘i thiá»ƒu `1.21.0`, `enableNetworkPolicy=true`, `aws-eks-nodeagent` cÃ³ Ä‘Ãºng má»™t cá» `--enable-network-policy=true`, má»i node `aws-node` Ä‘Ã£ Ready vÃ  mode lÃ  `strict`. Cháº¡y láº¡i verifier sau má»—i láº§n cáº­p nháº­t VPC CNI add-on vÃ¬ thay Ä‘á»•i trá»±c tiáº¿p trÃªn DaemonSet cÃ³ thá»ƒ bá»‹ ghi Ä‘Ã¨.
Admission policies are deployed separately through Argo CD Applications. Sync `kyverno` first and wait for its controllers and CRDs to become ready; then sync `quantumshield-policies` and confirm the ValidatingPolicy resources are accepted; only after that sync `quantumshield-aws`. These applications have no automated sync. Kyverno 1.20.0 uses chart 3.10.0 according to the [official installation guide](https://kyverno.io/docs/installation/installation/).

7. Render a dedicated AWS GitOps workspace from the successful publisher report and Terraform outputs. This keeps generated account-specific values and image digests out of the source checkout. Enter the exact owner/repository that will receive the rendered tree and the intended branch or tag:

   ~~~powershell
   $gitRepository = Read-Host 'GitHub owner/repository for the GitOps tree'
   $targetRevision = Read-Host 'Git branch or tag for Argo CD'
   $renderedPath = Join-Path $env:TEMP ('qshield-aws-gitops-' + [guid]::NewGuid().ToString('N'))
   & ./scripts/render-aws-deployment.ps1 -PublishReportPath $publishReportPath -ExpectedAccountId $accountId -GitRepository $gitRepository -TargetRevision $targetRevision -OutputPath $renderedPath
   if ($LASTEXITCODE -ne 0) { throw 'AWS GitOps rendering failed.' }
   Get-Content -LiteralPath (Join-Path $renderedPath 'README.md')
   ~~~

   The renderer requires all 23 exact ECR repository@digest references and clean completed HIGH/CRITICAL scan counts. It verifies the current AWS caller account, resolves each publisher tag to the reported digest in ECR, and re-reads every digest's scan result before using the persistent and ephemeral Terraform outputs. Its AWS calls are STS/ECR reads only. It checks account/region/cluster consistency, substitutes image digests and AWS-specific values in a unique staging directory, rejects unresolved placeholders, and atomically publishes to a new output directory outside the source checkout. The Argo CD and Redis chart images use the same immutable `$releaseTag` from the publisher report. Review the generated diff, render overlays with kubectl kustomize, and run the configured policy scanners. Commit this generated tree to the owner-controlled GitOps repository before applying Argo CD Applications. The source checkout remains the place to update common manifests; regenerate this tree after changes to those sources or after publishing a new image release.

   After preparing and reviewing the output tree, install the pinned Argo CD chart and bootstrap its Kyverno ECR credential refresh using the generated files. All paths below are relative to the generated workspace:

   ~~~powershell
   Push-Location $renderedPath
   try {
     helm repo add argo https://argoproj.github.io/argo-helm --force-update
     if ($LASTEXITCODE -ne 0) { throw 'Could not configure the pinned Argo Helm repository.' }
     helm repo update argo
     if ($LASTEXITCODE -ne 0) { throw 'Could not refresh the pinned Argo Helm repository index.' }
     $argoChartDirectory = Join-Path $env:TEMP ('qshield-argo-chart-' + [guid]::NewGuid().ToString('N'))
     New-Item -ItemType Directory -Path $argoChartDirectory | Out-Null
     helm pull argo/argo-cd --version 10.20.4 --destination $argoChartDirectory
     if ($LASTEXITCODE -ne 0) { throw 'Could not download the pinned Argo CD chart.' }
     $argoChartPath = Join-Path $argoChartDirectory 'argo-cd-10.20.4.tgz'
     $argoChartSha256 = (Get-FileHash -LiteralPath $argoChartPath -Algorithm SHA256).Hash.ToLowerInvariant()
     if ($argoChartSha256 -ne 'e4bff97cb24481fdc6a55b5b9a9ce23df4e77b02e4d8319c3bd9c17d78038707') { throw 'Argo CD chart package SHA-256 mismatch; no cluster install was attempted.' }
     helm upgrade --install argocd $argoChartPath --namespace argocd --kube-context $eksContext --values argocd/bootstrap/helm-values.yaml --set-string global.image.tag=$releaseTag --set-string redis.image.tag=$releaseTag --wait --timeout 10m
     if ($LASTEXITCODE -ne 0) { throw 'Argo CD Helm installation failed; inspect Pods and events before retrying.' }
     kubectl --context $eksContext apply -f argocd/bootstrap/kyverno-ecr-credentials.yaml
     if ($LASTEXITCODE -ne 0) { throw 'Could not install the Kyverno ECR credential refresh RBAC, Secret and CronJob.' }
     $initialRefreshJob = 'argocd-ecr-credential-refresh-initial-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
     kubectl --context $eksContext create job $initialRefreshJob --from=cronjob/argocd-ecr-credential-refresh -n argocd
     if ($LASTEXITCODE -ne 0) { throw 'Could not start the initial ECR credential refresh.' }
     kubectl --context $eksContext wait --for=condition=complete "job/$initialRefreshJob" -n argocd --timeout=180s
     if ($LASTEXITCODE -ne 0) { throw 'The initial ECR credential refresh did not complete; do not start Argo reconciliation.' }
     kubectl --context $eksContext apply -f argocd/app-of-apps.yaml
     if ($LASTEXITCODE -ne 0) { throw 'Could not apply the Argo CD root Application.' }
   } finally { Pop-Location }
   ~~~

   Terraform output validation, AWS identity/ECR checks, and manifest generation are read-only. Review generated manifests and externally provisioned Secrets before cluster changes. Argo sync remains manual; deploy Kyverno first, then its policies, and finally workloads.

8. XÃ¡c minh CNI network policy, EBS CSI, node allocatable, OIDC/IRSA vÃ  Argo sync.
   Sau khi Argo Ä‘Ã£ Ä‘á»“ng bá»™ Grafana vÃ  Secret `quantumshield-grafana-auth` tá»“n táº¡i trong namespace `monitoring`, chá»‰ má»Ÿ dashboard qua loopback:

   ```powershell
   kubectl --context $eksContext -n monitoring port-forward --address 127.0.0.1 svc/grafana 3000:3000
   ```

   ÄÄƒng nháº­p báº±ng `admin` vÃ  máº­t kháº©u trong Secret Ä‘Ã£ nháº­p trÆ°á»›c Argo sync. KhÃ´ng táº¡o public Ingress/LoadBalancer cho dashboard.

9. XÃ¡c minh TLS PQC tá»«ng hop, receipt WORM vÃ  kiá»ƒm tra restore. KhÃ´ng gá»­i credential qua chat.
10. Sau demo, dÃ¹ng guide FinOps Ä‘á»ƒ teardown lá»›p ephemeral, kiá»ƒm kÃª vÃ  giá»¯ evidence.

Assistant khÃ´ng cháº¡y `terraform apply/destroy/import`, AWS mutation, cloud apply hoáº·c git push.

## Kyverno admission acceptance

After the AWS overlay is synced and the `boutique` namespace default-deny policy exists, run the admission probe with the explicit EKS context:

```powershell
.\scripts\probe-kyverno-admission.ps1 -Context $eksContext
```

The probe permits only a direct HTTPS EKS endpoint. It server-side dry-runs unique Pod manifests: the tag-only image must be denied by `require-image-digest`, while the non-root digest-pinned image must pass. It also impersonates `containment-mcp` to confirm a state-only paymentservice patch passes while a Pod-spec change and a non-paymentservice state change are denied. This requires operator permission to impersonate that service account and Ready active paymentservice/frontend Pods. All requests use server-side dry-run and persist no changes; record the API-server results in the handover evidence.


## Optional AWS Cloudflare Tunnel

Enable `cloudflare_tunnel_egress_enabled = true` in the ephemeral Terraform root and review the plan before applying. This adds only UDP/7844 egress to Cloudflare's 20 documented global Tunnel IPv4 endpoints. Create a remotely-managed tunnel and hostname route to `http://frontend.boutique.svc.cluster.local:80`; require a Cloudflare Access application and allow policy before exposing the hostname.

After the base AWS overlay has created namespace `boutique`, create the token Secret from a protected local file. Then change the existing `argocd/apps/quantumshield-aws.yaml` source path to `kustomize/overlays/aws-cloudflare` and let that same Application sync, so common resources retain a single GitOps owner.

```powershell
$tunnelTokenPath = Read-Host 'Path to the protected Cloudflare tunnel token file'
kubectl --context $eksContext -n boutique create secret generic cloudflare-tunnel-token `
  --from-file="token=$tunnelTokenPath" --dry-run=client -o yaml | `
  kubectl --context $eksContext apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Could not create the Cloudflare tunnel Secret.' }
```

The tunnel path uses the ECR-mirrored digest from the publisher output. Its connector-to-Cloudflare hop requires post-quantum key agreement; verify tunnel health and each other TLS hop separately. The AWS Terraform, EKS, ECR, DNS, Access policy, and tunnel have not been deployed or tested from this workspace.
