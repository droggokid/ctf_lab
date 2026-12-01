# Walkthrough

## 1. Follow the catalogue trail

Start with the public documents. One of them points to another document, which
in turn identifies a policy worth inspecting.

## 2. Find the old console

Policy `P-03` contains an operational note. Follow it to enter maintenance mode,
then use `help` and `jobs available` to learn how maintenance jobs reserve and
request resources.

## 3. Study the sealed report

`D-104` is the document you need. Its metadata contains an archive reference.
Run an integrity inspection of `D-104` and reconcile its assigned policy,
`P-02`. Inspect the completed jobs and compare the order in which the current
and archived workflows acquire resources.

## 4. Reveal the conflicting workflow

After both investigations complete, the vault reveals a legacy `replay` job.
Use the archive reference from `D-104`'s metadata. The replay reserves the policy
first and later requests the document; an unlock job does the reverse.

## 5. Create a circular wait

Start `replay VA-7B`. While it is still running and holds `P-02`, run
`unlock D-104`. Use `jobs inspect <job-id>` or `logs` to check what each job
holds and is waiting for. The timing window is short, so have both commands
ready to copy and paste before starting. Once the vault reports a resource
cycle, inspect the completed `unlock D-104` job for the recovered document and
flag.
