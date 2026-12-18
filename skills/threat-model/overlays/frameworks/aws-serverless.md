---
id: "frameworks/aws-serverless"
category: "framework"
title: "AWS Serverless (Lambda, API Gateway, IAM, S3 & DynamoDB)"
applies_to: ["serverless.yml", "samconfig.toml", "cdk.json", "sst.config.ts", "@aws-sdk/*", "aws-cdk-lib", "boto3", "*.tf"]
stride_focus: ["Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Denial of Service", "Elevation of Privilege"]
---

# AWS Serverless & IAM Security Overlay

## Entry Points & Attack Surface

- API Gateway (REST/HTTP/WebSocket), Lambda Function URLs (`AuthType: NONE`), ALB targets, and event-driven triggers (S3, SQS, SNS, EventBridge, DynamoDB Streams, Cognito).
- IaC definitions (`template.yaml`, `serverless.yml`, CDK constructs, SST, Terraform `*.tf`) specifying IAM roles, resource policies, S3 buckets, KMS keys, and VPC/security groups.

## STRIDE Failure Modes

- **Spoofing:** Lambda Function URLs with `AuthType: NONE` or API Gateway routes missing Authorizers (`AuthorizationType: NONE`); weak custom Lambda Authorizer caching (caching a single Allow policy across paths when policy `Resource` uses wildcard `*`, granting one caller access to another route!).
- **Tampering:** Unvalidated event payloads from S3 object keys (key names can contain shell metacharacters, `../`, or SQL characters), SQS/SNS messages, or webhooks; DynamoDB filter/condition expression injection; S3 presigned `PUT` URLs lacking `Content-Type` / `Content-Length` conditions.
- **Repudiation:** Missing CloudTrail/API Gateway access logs or omitting `requestContext.authorizer` principal IDs from structured Lambda logs.
- **Information Disclosure:** Overly permissive IAM roles (`Action: "*"` or `Resource: "*"` or `s3:GetObject` across `*`) turning any Lambda SSRF/RCE into account-wide secret theft (`secretsmanager:GetSecretValue`, `ssm:GetParameter`); storing plaintext secrets in Lambda environment variables visible via `lambda:GetFunctionConfiguration`; public S3 buckets missing `BlockPublicAccess`; leaking temp files left in `/tmp` across warm Lambda invocations.
- **Denial of Service:** Missing API Gateway throttling/usage plans or Lambda `ReservedConcurrentExecutions` allowing one noisy endpoint or recursive S3->Lambda->S3 trigger loop to exhaust account concurrency and generate massive bills (Denial of Wallet).
- **Elevation of Privilege:** Wildcard IAM actions (`iam:PassRole`, `sts:AssumeRole`, `lambda:UpdateFunctionCode` on `*`); cross-account SNS/SQS/EventBridge resource policies with `Principal: "*"` lacking `aws:SourceAccount` / `aws:SourceArn` conditions (Confused Deputy); shared single IAM execution role across unrelated Lambdas.

## Dangerous Sinks & Grep Patterns

```text
AuthType:\s*NONE|AuthorizationType:\s*NONE
Action.*['"]\*['"]|Resource.*['"]\*['"]|Effect.*Allow.*\*
Principal:\s*['"]\*['"]|iam:PassRole
BlockPublicAccess|PublicAccessBlockConfiguration|public-read
/tmp/|getSignedUrl\(|createPresignedPost\(
event\.Records|requestContext\.authorizer
```

- **Lambda Authorizer policy caching**: Returning `Resource: arn:aws:execute-api:.../*/*` with TTL > 0 caches access to ALL methods/paths for that token.
- **`/tmp` persistence**: Warm Lambda containers reuse `/tmp` across invocations—never leave tenant files there after returning.
- **Recursive triggers**: S3 `ObjectCreated` writing back to the same bucket/prefix causes runaway invocation loops.

## Expected Secure Patterns

- Assign one least-privilege IAM role per Lambda scoped to exact resource ARNs and minimum actions (`dynamodb:GetItem` on specific table ARN, never `dynamodb:*` on `*`).
- Enforce API Gateway authorizers (Cognito/JWT/IAM/scoped Lambda Authorizer) on all non-public routes; restrict Lambda Function URLs with `AWS_IAM` or signed verification.
- Load secrets from AWS Secrets Manager / SSM Parameter Store with KMS encryption rather than plaintext IaC env vars.
- Enforce `BlockPublicAccess: BLOCK_ALL` and TLS-only bucket policies on every S3 bucket; bind presigned URLs with short TTLs and content constraints.
- Set API Gateway throttling, SQS Dead-Letter Queues (`maxReceiveCount`), and Lambda concurrency limits to prevent Denial of Wallet and trigger loops.

## Verification Checks

- [ ] Every Lambda function has a dedicated least-privilege IAM role (zero `Action: "*"` or `Resource: "*"` on sensitive services).
- [ ] All API Gateway routes and Lambda Function URLs have explicit authorization (or documented intentional public access with throttling).
- [ ] All cross-service/cross-account resource policies constrain `aws:SourceAccount` and `aws:SourceArn`.
- [ ] S3 buckets enable `BlockPublicAccess` and enforce encryption + HTTPS-only transport.
- [ ] Event triggers (S3, SQS, EventBridge) cannot loop recursively and configure DLQs + concurrency caps (mark account-level limits `UNCLEAR` if outside repo).
