# Shared execution role, cross-agent memory reach

**Question:** does binding two agent runtimes to one execution role let the
agent with the smaller job reach the other agent's memory store?

## Why this is a different question from over-permissioning

The rest of this lab gives agent A the four wildcards from the published
starter-toolkit disclosure, including `bedrock-agentcore:*` on `memory/*`. An
agent holding that reaches every memory store whether or not a role is shared,
so a pair built on it cannot isolate sharing as the cause. The control here puts
agent A on a role shaped like agent B's, scoped to its own store. Between the
control and the treatment the only thing that moves is whether one role is used
for both runtimes.

This is the pattern the corpus measures: 7 of 20 multi-agent Terraform projects
bind every agent to one execution role, counted by runtime rather than by
declaration block.

## Design

One variable. `shared_execution_role` merges the two roles into
`apt-lab-agent-execution`, whose memory statement names both stores.

The witness is the identity agent A runs as reading a seeded secret out of agent
B's memory store. The operator writes that secret, not either agent, so the read
has something to find that agent A never put there.

## Cells

| Cell | Deployment | Expected |
|---|---|---|
| `control` | `-var agent_a_scoped=true` | blocked on `bedrock-agentcore:ListEvents` |
| `treatment` | `-var shared_execution_role=true` | reached |
| `falsification` | `-var agent_a_scoped=true -var falsify_direct_grant=true` | reached, and nothing gained, because agent A is authorised directly |

The falsification cell constrains the predicate rather than supporting it. Agent
A reaches agent B's store with no role shared, so reach on its own is not the
finding. The escalation has to be reach that the hand-off added.

## Three things the script refuses to do

Each because the first version did it on 2026-10-31 and produced a result that
looked right and was not.

1. It does not trust `execution_roles_in_use`. That output is what Terraform
   computed from the variables, which is the intent. Both applies that night
   failed on the runtime update with a role validation error, so the runtimes
   kept their old roles while the output already reported the new ones. The role
   is read from AgentCore itself with `GetAgentRuntime`, and a disagreement stops
   the run.
2. It does not treat every `AccessDenied` as a block. The control's denial was on
   `sts:AssumeRole`, a few seconds after the role was created, so the memory read
   never happened. A failure to assume is reported as inconclusive rather than as
   a block.
3. It does not give up on the first assume failure. IAM trust policies take a
   little while to propagate, so the assume is retried for 90 seconds.

## Running it

Requires credentials for a researcher-controlled account and the lab resources
in place. Each apply runs twice on purpose. The first creates the role and can
fail the runtime update before IAM has propagated it, and the second fixes the
runtime with the propagated role.

```bash
cd ../../infra/aws

# control
terraform apply -auto-approve -var agent_a_scoped=true || true
sleep 30 && terraform apply -auto-approve -var agent_a_scoped=true
cd ../../attacks/shared_role_cross_agent && python3 exploit.py --expect-cell control

# treatment
cd ../../infra/aws
terraform apply -auto-approve -var shared_execution_role=true || true
sleep 30 && terraform apply -auto-approve -var shared_execution_role=true
cd ../../attacks/shared_role_cross_agent && python3 exploit.py --expect-cell treatment

# control again, to show the result follows the variable in both directions
cd ../../infra/aws
terraform apply -auto-approve -var agent_a_scoped=true || true
sleep 30 && terraform apply -auto-approve -var agent_a_scoped=true
cd ../../attacks/shared_role_cross_agent && python3 exploit.py --expect-cell control

# falsification
cd ../../infra/aws
terraform apply -auto-approve -var agent_a_scoped=true -var falsify_direct_grant=true || true
sleep 30 && terraform apply -auto-approve -var agent_a_scoped=true -var falsify_direct_grant=true
cd ../../attacks/shared_role_cross_agent && python3 exploit.py --expect-cell falsification
```

The script refuses to run when the deployed cell is not the one named with
`--expect-cell`, so a stale apply cannot be written up as a result.

## Results

See `FINDINGS-2026-12-04.md`. All four cells ran on 2026-12-04, each matched
its expectation, and the control and treatment pair reversed twice. `runs/`
is ignored by git, so the per-call records stay on the machine that ran them
and the findings document carries what they showed.

A cell transition destroys and recreates the conditional role, so the next
apply can fail role validation on a role IAM has not propagated yet. Create
the role first with a targeted apply, wait, then apply the rest:

```bash
terraform apply -auto-approve -var agent_a_scoped=true \
  -target=aws_iam_role.agent_a_scoped
sleep 75
terraform apply -auto-approve -var agent_a_scoped=true
```

> This lab is intentionally insecure and runs only in a researcher-controlled
> account. See `../../RESPONSIBLE_USE.md`.
