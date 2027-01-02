# Separate operators: who holds what

*Draft for review, 2 January 2027. Nothing here is built yet.*

## The problem

The prototype shows that the logic works. It does not show that the control works, because one person holds everything: the Coder admin login, the recorder, the signing key, the records, the GitHub App, the merge rule, and the approving account. That person could get their own work approved by signing a false record, deleting a true one, editing the identity map, posting a pass as the App, removing the merge rule, or logging in to Coder as someone else.

## The goal

1. **Nobody who can approve a change can influence the evidence about it.** This must be *prevented*.
2. **No single operator can quietly fake the evidence.** This cannot be fully prevented, so it must be *detected*.

The second goal is weaker on purpose. Someone with root on the machine that runs the workspaces can always lie about what happened there. The design makes that lie visible to someone else.

## Three groups

| Group | Holds | Could abuse it by | Must never |
|---|---|---|---|
| **Run operators** | Workspace hosts, Coder admin, templates, the recorder, the record signing key | Leaving someone out of a record | Approve, or hold the App key |
| **Check operators** | The checker App's key, the identity map, the list of trusted signers, the merge rule | Posting a false pass, or removing the rule | Approve, or hold the signing key |
| **Approvers and developers** | Their own login and nothing else | Sharing a login | Hold any key or admin role above |

**Two people are enough for the first goal:** one who operates everything and never approves, and one who approves and operates nothing. **The second goal needs three,** with the two operator groups held by different people.

Agents belong to none of these groups. An agent never holds a key from this table.

## What has to change

### 1. Use two GitHub Apps
Today one App opens pull requests, pushes code, and posts the verdict. Split it:
- **Publisher:** contents and pull requests. Held by run operators.
- **Checker:** checks and commit statuses, with read access to the rest. Held by check operators. The merge rule names this App.

A stolen publisher key can then open a pull request but not pass it.

### 2. Stop trusting `record_admins` to be filled in by hand
The check already ignores approvals from listed operators, but the list is empty in our tests, and nothing notices.
- Ignore any approver with admin access to the repository, because they can edit the merge rule.
- Fail if the operator list is empty, unless a test flag says otherwise.
- Show the operators and the version of the identity map in each result.

With this in place, our own GitHub demo would fail. That is the right answer: its approver is also its admin.

### 3. Make missing records visible
Anyone who can delete a record today can hide a contributor. If two runs produced the same code, deleting the one that names Bob makes his approval count.
- Number every record, and include the hash of the previous one in the signed content.
- The check remembers the last number it saw from each signer, and fails if one is missing or changed.
- Give the run operators' database login permission to add records, but not to change or delete them. Check operators keep their own copy.

### 4. Take names from logins, not from callers
The Coder recorder learns who someone is from their session. The newer microVM runner does not: `run_and_seal()` accepts a list of people from whoever calls it, and signs it. Its records are only as honest as the caller, so they should not count towards approval until the list comes from an authenticated request.

Coder itself should use single sign-on. At the moment its admin sets everyone's password and could log in as them.

### 5. Review changes to the trust settings
Keep the identity map, operator list, and trusted signers in a repository where a change needs approval from someone in the *other* operator group. Run the check from a known version, and print that version in its result.

### 6. Keep the keys where they cannot be copied
- The signing key and the checker key live on different machines, under different administrators.
- Use hardware or a vault that signs without revealing the key, where available.
- Keep a written way to replace each key. Records signed before a suspected theft must be treated as unproven.

### 7. Allow emergencies, in the open
Sometimes a merge cannot wait. Allow a named person to bypass the rule, but record who, when, and why, and require a second person to review it afterwards. A hidden bypass is worse than none.

## How we would know it works

Each boundary gets a test that tries to cross it:

| Attempt | Expected |
|---|---|
| An approver tries to read either key, write a record, or edit the merge rule | Refused |
| A repository admin approves | Approval ignored |
| A run operator deletes or edits a record | Check fails and names the gap |
| A run operator posts a pass | GitHub refuses: wrong App |
| A check operator forges a record | Refused: untrusted signer |
| A run operator leaves Bob out of a new record | **Not prevented.** Look for a mismatch with Coder's own connection data, where available |
| A check operator posts a false pass | **Not prevented.** Anyone with the records can rerun the check and see the difference |

The last two rows are the limit of this design. They need an independent person who actually looks: a scheduled recheck, run by someone outside both operator groups (a developer or an auditor, for example), that reports any disagreement.

## Order of work

1. **Software boundaries (one person).** Changes 1 to 4, with each group as a separate system user, ideally on separate machines. This proves that the walls exist, not that different people stand behind them.
2. **A second person approves.** Move the demo repository and Apps to a free GitHub organization. The second person is a member with write access and nothing else. This meets the first goal.
3. **A third person, or a second organization, holds the checker.** Add change 5 and the independent recheck. This meets the second goal.

## What this does not solve

- Two people who agree to cheat, such as an approver and one operator. The design raises the number needed from one to two; it does not remove the risk.
- A shared login, or instructions passed outside the system.
- Root on a workspace host, beyond making its lies easier to spot.
- Whether an auditor would accept this. That needs an auditor.

## Decisions needed

1. **Is there a second person** who could act as approver for a short test? Without one, we stop after step 1.
2. **Is a free GitHub organization acceptable** for the demo? On a personal account, the owner can always edit the merge rule, and that cannot be delegated away.
3. **Should microVM records be refused for now?** I recommend yes, until change 4 is done.
