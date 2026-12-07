---
description: Sweep this machine for leaked keys, secrets left by coding agents, and API keys to clean up. Runs the keysweep workflow.
argument-hint: "[scan | verify | report | export | redact | audit | fix | guard]"
---

Follow the keysweep skill at `skills/keysweep/SKILL.md`.

The user asked: $ARGUMENTS

Start at doctor, then continue the workflow. If the argument names one step,
do the earlier steps that the step depends on (a verify needs a scan, an apply
needs a plan and a yes) and do not skip consent.

Never print a raw secret. Never call the network, write an encrypted export,
redact, or change the firewall until the user agrees. Pause a heavy audit
instead of killing it. Treat rkhunter and chkrootkit output with the tool's
triage.
