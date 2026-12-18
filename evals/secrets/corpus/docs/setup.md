# Setup

Create a token at GitHub → Settings → Developer settings. It looks like
`ghp_` followed by 36 characters, for example `ghp_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX`.

Set it in your shell, not in a file:

```sh
export GITHUB_TOKEN=<your token>
export OPENAI_API_KEY=sk-...
aws configure set aws_secret_access_key "$AWS_SECRET_ACCESS_KEY"
```

The webhook URL has the form `https://hooks.slack.com/services/T.../B.../...`.
A private key starts with `-----BEGIN OPENSSH PRIVATE KEY-----`; keep it out of the repository.
