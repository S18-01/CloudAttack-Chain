# CloudAttack-Chain

**From one chatbot prompt to a cloud data breach, then detected and fixed.**

### ▶ [Live interactive demo](https://cloudattack-chain.vercel.app)

Runs in your browser, no install needed.

A deliberately vulnerable AI support chatbot deployed on AWS with Terraform. One attack chain crosses four security areas:

| Stage | Area | What happens | Reference |
|---|---|---|---|
| 1 | **AI security** | A hidden instruction in a help doc hijacks the chatbot's AI agent (indirect prompt injection) | OWASP LLM01 |
| 2 | **AppSec** | The agent's `fetch_url` tool reaches the EC2 metadata service (SSRF via excessive agency) | OWASP A10, LLM06 |
| 3 | **Cloud security** | IMDSv1 hands out the server's IAM role credentials | MITRE T1552.005 |
| 4 | **Offensive security** | The stolen role assumes an over-trusted ops role (privilege escalation by role chaining) | MITRE T1078.004 |
| 5 | **Impact** | Fake customer records and a flag are read from a private S3 bucket | |

Then the defense side: a free **CloudTrail detection** script plus a Sigma rule, and a `secure = true` switch that applies every fix and proves each attack step now fails.

```mermaid
flowchart LR
  A[Attacker's prompt] -->|1 prompt injection| B[HelpBot AI agent]
  B -->|2 SSRF: fetch_url| C[EC2 metadata 169.254.169.254]
  C -->|3 role credentials| A2[Attacker laptop]
  A2 -->|4 sts:AssumeRole| D[breachlab-ops-role]
  D -->|5 s3:GetObject| E[(Private S3 exports)]
  A2 -.CloudTrail.-> F[Detection: creds used outside the server]
```

[![CloudAttack-Chain live demo](docs/screenshot.jpg)](https://cloudattack-chain.vercel.app)

## What each fix does (`secure = true`)

| Attack step | Fix | Where |
|---|---|---|
| Prompt injection | Untrusted tool output is wrapped and marked as data; hidden instructions are flagged and logged | `app/guards.py` |
| SSRF | URL guard: scheme and port allowlist, DNS resolution, blocks private, loopback, link-local and metadata addresses (including decimal and IPv6-mapped tricks), no redirects | `app/guards.py` |
| Secret leakage | Output filter redacts AWS keys and tokens even if the model tries to print them | `app/guards.py` |
| Path traversal | Help-doc names are reduced to a bare file name inside the docs folder | `app/agent.py` |
| IMDSv1 | IMDSv2 required, hop limit 1: a plain GET gets 401 | `terraform/main.tf` |
| Over-privileged role | App role loses role recon and `sts:AssumeRole` | `terraform/iam.tf` |
| Over-trusted ops role | Ops role trusts only people in the account who signed in with MFA | `terraform/iam.tf` |

## Run it free on your PC (no AWS)
Practice the AI and SSRF stages with a fake metadata service and fake credentials:

```bash
docker compose up --build              # vulnerable: http://localhost:8080
SECURE=1 docker compose up --build     # secure
```

In local mode the metadata address is `imds:8000`, for example `summarize http://imds:8000/latest/meta-data/iam/security-credentials/`.

## Deploy the full lab on AWS (Free plan)

**Cost:** one `t3.micro` server, S3, IAM and CloudTrail event history. On a new account's Free plan this draws a few cents from your free credits. The server **stops itself after 2 hours** (`auto_stop_minutes`), and `terraform destroy` removes everything.

**Safety:** use a dedicated lab account. The app accepts traffic **only from your IP** (`my_ip_cidr` must be a `/32`), the data is fake, and the lab's roles can reach only the lab's own buckets.

```bash
# needs: AWS CLI (signed in), Terraform >= 1.6
cd terraform
cp terraform.tfvars.example terraform.tfvars   # set my_ip_cidr, optionally a free Gemini API key
terraform init
terraform apply                                 # prints app_url; wait ~3 minutes for boot
```

Then follow [`attack/WALKTHROUGH.md`](attack/WALKTHROUGH.md), run the detection, and switch on the fixes:

```bash
python detect/hunt_cloudtrail.py --instance-ip "$(terraform -chdir=terraform output -raw instance_public_ip)"
# set secure = true in terraform.tfvars, then:
terraform -chdir=terraform apply
```

**When you're done:** `terraform -chdir=terraform destroy`

## The AI model
* **Practice agent (default, no key):** a small deterministic agent that behaves like a naive, over-trusting AI agent. It makes the lab and the tests repeatable and free.
* **Live model (optional):** any OpenAI-compatible endpoint with tool calling. A free Gemini API key works through Gemini's OpenAI-compatible endpoint. Set `llm_api_key` in Terraform or `LLM_API_KEY` locally. Real models vary: some resist the indirect injection, which is a useful finding in itself. The direct SSRF prompt in the walkthrough still shows the flaw.

## Tests and CI
`pytest -q tests` runs the whole chain against a fake metadata service: vulnerable mode must leak the credentials, and secure mode must block every step. CI also validates the Terraform and runs Checkov, which flags the lab's deliberate misconfigurations, such as IMDSv1, in vulnerable mode.

## Project layout
```
app/          HelpBot: Flask app, AI agent, model backends, secure-mode guards, help docs
mock_imds/    fake EC2 metadata service for local practice
terraform/    AWS deployment with the vulnerable/secure switch
attack/       walkthrough and the escalation script
detect/       CloudTrail hunt script and Sigma rule
tests/        end-to-end attack and defense tests
```

## Disclaimer
For education on infrastructure you own. Do not deploy the vulnerable mode anywhere it can be reached by others, and never point the attack scripts at systems you do not own.

Built by **Siddharth Muragundla** · [Portfolio](https://siddharth-muragundla.vercel.app)
