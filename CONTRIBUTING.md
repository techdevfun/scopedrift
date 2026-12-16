# Contributing

Thanks for looking. This is a small, zero-dependency tool; keep it that
way unless there is a strong reason.

## Develop

    npm ci
    npm test
    npm run lint
    node scripts/preflight.js

If you change matching, audit, or diff logic, add a test that would
fail on the old behaviour, especially around false PASS / false ALLOW
paths: anything that cannot be proven in scope must stay REVIEW or
DENY, never PASS or ALLOW. Exclusions always win over targets, and
removed targets never net against added ones in a diff.

## Reporting a false PASS or false ALLOW

Open an issue with the exact scope file (redact real targets first),
the command, the --json output, and what you expected. Those reports
are the most valuable kind for this tool. Never paste a real
engagement scope, client name, or authorization document into an
issue.
