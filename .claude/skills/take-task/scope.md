# A task's document

`docs/tasks/<id>.md` holds what the entry's three lines cannot. An open task
alone has one. The commit that finishes the task deletes it.

```markdown
# CRL-T000 fix: <title>

Task detail for **CRL-T000**.
```

## Task form

```yaml
goal: One sentence, true after the task and not before.
facts:
  - fact: what is true today
    source: a test, `path/to/file.rs` with its function, or a citation
    reason: why the task needs it
change:
  - what to change, and where
done_when:
  - a check someone else can run, with the bound of any figure
ask: []
waits_for: []
```

| Field | Holds |
|---|---|
| `facts` | none that a test already holds: name the test |
| `ask` | questions for the owner, one an item: each is answered on its own |
| `waits_for` | task IDs on this one line, which `make status` reads |

- The limits: [size limits](../../../docs/harness.md#size-limits).
- Name a function, a test or an entry, not a line number.
