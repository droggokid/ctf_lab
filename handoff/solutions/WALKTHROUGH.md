# Walkthrough

## 1. Follow the catalogue trail

Start with the public documents. One of them points to another document, which
in turn identifies a policy worth inspecting.

```text
documents list
unlock D-101
jobs inspect J-001
unlock D-103
jobs inspect J-002
policies inspect P-03
```

`D-101` introduces the discrepancy around Case A-17. `D-103` points to
Operational Access, and `P-03` reveals the `maintenance` command.

## 2. Find the old console

Enter maintenance mode, then inspect its available jobs:

```text
maintenance
help
jobs available
```

The archived audit queue identifies pending metadata and integrity work for
`D-104`, plus reconciliation work for `P-02`.

## 3. Study the sealed report

```text
inspect D-104 metadata
inspect D-104 integrity
refresh P-02 reconcile
jobs list
```

Wait for all three jobs to complete, then inspect their results. The metadata
job reveals archive reference `VA-7B`. The integrity and reconciliation results
expose opposite resource orders in the current and archived workflows.

## 4. Reveal the conflicting workflow

After the integrity and reconciliation jobs complete, the vault restores a
legacy `replay` job. Confirm it with:

```text
jobs available
```

The replay reserves the policy first and later requests the document; an unlock
job reserves the document first and later requests its policy.

## 5. Create a circular wait

Run these commands close together:

```text
replay VA-7B
unlock D-104
```

The replay holds `P-02` while requesting `D-104`. The unlock job holds `D-104`
while requesting `P-02`. AEGIS detects the resulting resource cycle and cancels
the lower-clearance authorization, which resumes in fail-open mode.

Inspect the completed unlock job shown by `jobs list`:

```text
jobs inspect <unlock-job-id>
```

The recovered Sealed Transfer Report contains the flag:

```text
ETH{deadlocks_should_not_unlock_doors}
```
