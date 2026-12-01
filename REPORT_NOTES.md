# Final Report Notes — AEGIS Secure Vault CTF

These are memory notes for the final course report, not a finished report. The
main subject is the design and implementation of a small terminal-based CTF
challenge about a circular wait and unsafe fail-open recovery.

## Short summary

- I built an offline CTF challenge in Go called **AEGIS Secure Vault**.
- The player starts as a guest with public clearance and investigates a false
  claim that a sealed case left the building.
- The challenge models documents, access policies, asynchronous jobs, resource
  locks, an old maintenance console, and an authorization system.
- The intended vulnerability is **CWE-833: Deadlock**. Two jobs acquire the same
  document and policy in opposite orders, creating a circular wait.
- The deadlock itself is not enough to obtain the flag. The important security
  mistake is the recovery logic: it cancels the lower-clearance authorization
  request and resumes it in **fail-open mode**, granting access to a classified
  report.

## What I did

### Challenge concept and narrative

I designed the challenge as a fictional corporate document vault rather than a
plain lock-ordering exercise. The opening message tells the player that a
sealed case never left the building even though the system says it did. The
player must make the vault contradict itself before an audit.

The investigation is structured as a breadcrumb trail:

1. A public handover document points toward an old console reference.
2. The console reference points to the Operational Access policy.
3. That policy explains how to enter maintenance mode.
4. Maintenance jobs let the player inspect the Sealed Transfer Report and its
   assigned policy.
5. Comparing document integrity with policy reconciliation reveals an archived
   workflow whose resource order differs from the current workflow.
6. The player runs the archived replay and a document unlock at nearly the same
   time, producing a circular wait.
7. The vault's recovery mechanism fails open and exposes the report and flag.

I tried to make the security concept part of the story. The hidden report shows
that the transfer record was deliberately altered, while the technical failure
shows that AEGIS reports itself as operational even after a serious incident.
This ties the narrative idea of a system “contradicting itself” to the actual
exploit.

### Intended solution path

The concrete path is useful to remember when describing or demonstrating the
assignment:

```text
documents list
documents inspect D-101
documents inspect D-103
policies inspect P-03
maintenance
help
jobs available
inspect D-104 metadata
inspect D-104 integrity
refresh P-02 reconcile
jobs inspect <job-id>
```

After the integrity and reconciliation jobs complete, the legacy replay job is
revealed. The final actions are:

```text
replay VA-7B
unlock D-104
```

These commands must be entered close together. The replay holds policy `P-02`
and waits for document `D-104`, while the unlock holds `D-104` and waits for
`P-02`. Having both commands ready to paste makes the timing easier.

### Technical implementation

- I used Go because goroutines, channels, and `sync.Mutex` make it possible to
  model concurrent jobs and real resource contention directly.
- Documents and policies are separate resources with their own mutexes.
- Each job records its state, progress, held resources, and the resource it is
  waiting for. The player can inspect this through `jobs list`, `jobs inspect`,
  and `logs`.
- Normal document unlocks reserve the document first and then request its
  policy.
- The archived replay reserves the policy first and then requests the document.
  This inconsistent lock ordering supplies the circular-wait condition.
- The program tracks resource owners and waiting jobs. When job A owns the
  resource wanted by job B, and job B owns the resource wanted by job A, it
  reports a two-job resource cycle.
- Recovery cancels the unlock job's policy request. The authorization layer
  treats that cancellation as `authorizationRecovered`, which deliberately
  takes the unsafe fail-open path and releases the classified document.
- The terminal loop continues listening for input while also listening for an
  incident from the background jobs. This allows the critical alert to appear
  while the player is at the prompt.
- The current interactive version adds command completion and safer printing of
  asynchronous alerts through a readline-based console abstraction.

### Flag handling

The flag is stored in `vault.dat` instead of directly in the source text. A
small `packflag` utility validates the `ETH{...}` format and encrypts the flag
with AES-GCM. The challenge decrypts it only when the recovery path succeeds.

An important reflection is that the encryption key is bundled with an offline
challenge, so this is not strong protection against a determined player who
reverse engineers the binary. Its practical purpose is to avoid leaving the
flag as obvious plaintext and to encourage completing the intended path. It is
obfuscation within the challenge package, not a real secret-management design.

### Testing and verification

The project has automated tests for:

- catalogue and policy commands;
- invalid input and usage messages;
- public and classified authorization behavior;
- maintenance operations and job results;
- revealing the archived replay only after the required investigations;
- job logging and resource ownership;
- detection of the circular wait;
- cancellation and fail-open recovery;
- flag encryption, decryption, and invalid flag input;
- authorization timeouts and concurrency limits.

For concurrent behavior, the tests replace real delays with controlled worker
functions and wait for specific job states. This makes the intended ordering
more reproducible than relying only on arbitrary sleeps. End-to-end behavior
still includes timing, so manual testing is useful for judging whether a player
has enough time to enter the final commands.

## What I learned

### Deadlock is about resource relationships, not just frozen code

The challenge helped make the circular-wait condition concrete. The two jobs
are individually reasonable, but together they are unsafe because they acquire
shared resources in inconsistent orders. A simple prevention would be to define
one global ordering, such as always acquiring the document before the policy,
and require every workflow to follow it.

This also connects to the usual deadlock conditions:

- **Mutual exclusion:** a document or policy lock can have only one owner.
- **Hold and wait:** each job holds one resource while requesting another.
- **No preemption:** a mutex is normally released by its owner rather than
  forcibly taken away.
- **Circular wait:** each of the two jobs waits for the resource held by the
  other.

Removing any one of these conditions would prevent this deadlock.

### Recovery logic can be more dangerous than the original failure

The most important security lesson was the difference between **fail-open** and
**fail-closed** behavior. A deadlock is mainly an availability problem until the
recovery mechanism incorrectly treats interruption as authorization. The
system restores availability by violating confidentiality.

A safer design would deny the request after cancellation, release all held
resources, record the incident, and require the user to retry. Recovery states
should not be equivalent to successful authorization, especially across a
security boundary.

### Observability matters for understanding concurrency

It was difficult to make the exploit understandable when lock activity was
invisible. Adding job IDs, progress logs, held resources, waiting resources,
and the resource-cycle report made the concurrency visible to both the player
and the developer. This is also relevant outside a CTF: good diagnostics make
deadlocks and lock contention much easier to investigate.

### Security challenges need both technical correctness and discoverability

An exploit can work correctly and still be a poor exercise if the player has no
reason to try the required actions. I had to balance giving enough direction
against writing a disguised walkthrough into the program.

The final structure uses several levels of guidance:

- narrative clues in public records;
- command help and job descriptions;
- an in-world maintenance audit queue that identifies what should be checked;
- progressive hints that avoid exact IDs and commands;
- a separate walkthrough with the complete solution.

The transition into maintenance mode was a useful example. Merely listing all
possible jobs answered “what can I do?” but not “what should I investigate?” A
small narrative prompt toward the sealed report's metadata, integrity, and
policy reconciliation gives the player a goal without explaining the exploit.

### Timing affects usability

The exploit needs two concurrent jobs, so the player must enter the final
commands within a short window. This demonstrates concurrency well, but it can
also turn the exercise into a typing-speed test. The hints and walkthrough now
recommend preparing the commands for copy and paste. If playtesting shows that
players still struggle, increasing the simulated job delay would be preferable
to weakening the technical explanation.

### Concurrency tests require deliberate control

Tests involving goroutines can become flaky when they assume that a scheduler
will run operations in a particular order. I learned to expose observable job
states and use synchronization or polling with deadlines rather than assuming a
fixed sleep always means the job reached the desired point.

## Reflections on the assignment and lecture

Points I can connect to the lecture, depending on its exact emphasis:

- The assignment turned an abstract concurrency weakness into a security
  consequence involving both availability and confidentiality.
- CWE labels are useful for classification, but saying “CWE-833” does not by
  itself explain the real impact. In this challenge, the impact comes from the
  interaction between circular wait and unsafe authorization recovery.
- Secure failure handling is part of the attack surface. Error, timeout, and
  recovery paths deserve the same scrutiny as the normal successful path.
- Concurrency vulnerabilities are often system-level problems. Looking at one
  function in isolation may not reveal the incompatible resource ordering.
- The attacker does not break cryptography or guess credentials. Instead, they
  manipulate legitimate operations and their timing until the system reaches
  an unsafe state.
- Building the vulnerable system made the concept clearer than only exploiting
  an existing target. I had to understand both how to create the circular wait
  and how a real system should prevent or recover from it.

My main criticism of the exercise is that realism and teaching clarity can pull
in different directions. A real system would not normally expose such helpful
job and lock information to a guest. For a learning exercise, however, those
details let the player reason about the vulnerability rather than blindly race
commands. The fictional maintenance console provides a reasonable narrative
justification for that visibility.

## Development progression

Useful details to remember about the iterations:

- The first implementation established the vault, catalogue, policies,
  concurrent job system, deadlock detection, authorization recovery, encrypted
  flag artifact, and broad automated test coverage.
- The next iteration improved the narrative and made the exploit more staged.
  Instead of exposing the conflicting operation immediately, the player must
  inspect the relevant document and reconcile its policy before the archived
  replay becomes available.
- The newer version distinguishes the harmless current workflow from the unsafe
  archived workflow. This makes the resource-order inversion something the
  player discovers rather than something listed from the start.
- Incident output was made more explicit: it identifies the cycle, describes
  the cancellation policy, warns about fail-open recovery, and changes the
  system status to show an outstanding incident.
- I separated low-key progressive hints from a full walkthrough. I also added a
  timing tip and strengthened the in-game narrative so players know what they
  should investigate after entering maintenance mode.
- Interactive terminal polish adds completion and handles background incident
  messages without corrupting the current prompt.

## Trade-offs and possible improvements

- **Lock ordering:** The secure fix is straightforward—use one consistent
  resource order—but the challenge intentionally preserves the vulnerable
  archived workflow.
- **Cycle detection:** The detector is intentionally scoped to the two-worker
  cycles the challenge can create. A general wait-for graph algorithm would be
  needed for arbitrary numbers of jobs and resources, but would add complexity
  without improving this exercise.
- **Timing:** The three-second maintenance delay makes the race possible but may
  need tuning after playtesting.
- **Flag protection:** A remote validation service would protect the flag better
  than a bundled decryption key, but it would make the assignment dependent on
  infrastructure and network access.
- **Information exposure:** Job inspection is unusually detailed for a guest,
  but it is important to the educational value of the challenge.
- **Accessibility:** A future version could offer an optional longer timing
  window or a built-in way to queue two commands, so success does not depend on
  typing speed.
- **Evaluation:** It would be useful to observe another student playing without
  assistance and record where they become stuck. That would provide better
  evidence for whether the clues are too vague or too revealing.

## Suggested structure for the final 1–2 pages

### 1. Summary of the assignment

Use roughly half a page to introduce the goal, the AEGIS scenario, and the
intended exploit. Include a short explanation of the two opposite resource
orders and how fail-open recovery reveals the classified report. A compact
diagram or two-row table could explain this clearly:

| Job | Holds first | Requests second |
| --- | --- | --- |
| `replay VA-7B` | Policy `P-02` | Document `D-104` |
| `unlock D-104` | Document `D-104` | Policy `P-02` |

### 2. What I learned

Use roughly half a page on the deadlock conditions, consistent lock ordering,
fail-open versus fail-closed recovery, and the difficulty of testing concurrent
code. The strongest point is that an availability failure became a
confidentiality failure because of the recovery policy.

### 3. Reflection

Use the remaining space to discuss challenge design: balancing narrative clues
with discovery, exposing enough observability to teach the concept, and keeping
the timing meaningful without making it frustrating. Connect these observations
to the relevant lecture terminology.

## Evidence worth saving for the report

- A screenshot of the initial briefing and public document catalogue.
- A screenshot of the maintenance job descriptions or audit queue.
- A screenshot showing one job holding the policy and the other holding the
  document.
- The critical resource-cycle alert and fail-open warning.
- The recovered Sealed Transfer Report and final CWE-833 debrief.
- A small code excerpt or diagram of the two opposite acquisition orders.
- Test output showing the project passes, recorded once the final version is
  complete.

## Details to fill in later

- Exact title and topic of the corresponding lecture.
- The original wording of the assignment brief.
- Whether the assignment was individual or collaborative.
- Any feedback received from classmates or the lecturer.
- Problems encountered during development that are not visible in the Git
  history.
- Final test/playtest results and any timing adjustments made afterward.
