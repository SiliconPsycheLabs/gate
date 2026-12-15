import Gate.Manager
/-
The properties the gate promises (its design's list of properties every change must keep), proven on the model.

`answer {}` is the faithful model (every switch of `Variant` off), the one differential testing runs against the
engine. For each theorem, `NonVacuity.lean` shows a broken variant on which the same statement is false.
-/
namespace Gate

/-! ## Errors propagate -/

def bad : Res → Bool
  | .error _ => true
  | .ok _ => false

@[simp] theorem bad_error (e : Stop) : bad (Except.error e) = true := rfl
@[simp] theorem bad_ok (x : List String) : bad (Except.ok x) = false := rfl

theorem bad_seqRes (a : Res) (b : Unit → Res) : bad (seqRes a b) = (bad a || bad (b ())) := by
  cases a with
  | error e => rfl
  | ok x =>
    simp only [seqRes]
    split <;> simp_all

/-- A refusal (or a crash) of any part of the body is a refusal of the action, whatever the other parts asked. -/
theorem core_nopass_of_bad (o : Oracle) (t : Table) (op : List String) (cl : List (String × List (String × JVal)))
    (tool : String) (args : List (String × JVal)) (td : Tool) (htool : t.tool? tool = some td)
    (hb : bad (body {} o t tool td args) = true) :
    ∀ a, answerCore {} o t op cl tool args = .ok a → a.outcome = .nopass ∨ (a.opening = true ∧ a.outcome = .pass) := by
  intro a h
  simp only [answerCore, htool] at h
  split at h
  · simp at *
  split at h
  · injection h with h; subst h; simp [no]
  split at h
  · injection h with h; subst h; simp
  split at h
  · injection h with h; subst h; simp [no]
  simp at h
  split at h
  · simp at h
  · injection h with h; subst h; simp [no]
  · rename_i asks hasks
    rw [hasks] at hb; simp at hb

/-- An answer that does not pass is never changed by the approvals. -/
theorem answer_of_core_not_ask (o : Oracle) (t : Table) (op : List String) (cl : List (String × List (String × JVal)))
    (tool : String) (args : List (String × JVal)) (a : Answer)
    (h : answerCore {} o t op cl tool args = .ok a) (hna : a.outcome ≠ .ask) :
    answer {} o t op cl tool args = .ok a := by
  simp only [answer, h]
  have : (a.outcome == .ask) = false := by simpa using hna
  simp [this]

/-! ## T1 closed by default -/

/-- A tool the table does not name does not pass. -/
theorem t1_unknown_tool (o : Oracle) (t : Table) (op : List String) (cl : List (String × List (String × JVal)))
    (tool : String) (args : List (String × JVal)) (h : t.tool? tool = none) :
    answer {} o t op cl tool args = .ok (no s!"the tool {tool} is not in the table") := by
  apply answer_of_core_not_ask
  · simp [answerCore, h]
  · simp [no]

/-- With no `other_keys`, the first loop of `_object` refuses as soon as a name is not a field. -/
theorem phase1_bad_of_undeclared (o : Oracle) (t : Table) (kvs : List (String × JVal)) (fs : List (String × Field))
    (at_ : String) (e : Bool) :
    ∀ names : List String, names.any (fun n => !(fs.find? (fun p => p.1 == n)).isSome) = true →
      bad (phase1 o t kvs fs none names at_ e) = true
  | [], h => by simp at h
  | n :: rest, h => by
    rw [phase1]
    by_cases hn : (fs.find? (fun p => p.1 == n)).isSome = true
    · simp only [hn, if_true]
      apply phase1_bad_of_undeclared
      simp only [List.any_cons, hn, Bool.not_true, Bool.false_or] at h
      exact h
    · simp only [hn]
      simp [bad]

theorem mem_sortStrs {x : String} {xs : List String} : x ∈ sortStrs xs ↔ x ∈ xs := by
  unfold sortStrs; exact List.mem_mergeSort

/-- An argument the tool does not declare does not pass (absent a person's opening of that exact action). -/
theorem t1_undeclared_argument (o : Oracle) (t : Table) (op : List String) (cl : List (String × List (String × JVal)))
    (tool : String) (args : List (String × JVal)) (td : Tool) (htool : t.tool? tool = some td)
    (k : String) (hk : k ∈ args.map (·.1)) (hund : (td.fields.find? (fun p => p.1 == k)).isSome = false) :
    ∀ a, answer {} o t op cl tool args = .ok a → a.outcome = .nopass ∨ a.opening = true := by
  have hb : bad (body {} o t tool td args) = true := by
    simp only [body, bad_seqRes]
    cases bad (everyLines o t tool (texts (.obj args))) <;> simp only [Bool.true_or, Bool.false_or]
    split
    · simp [bad]
    · rw [bad_seqRes]
      have : bad (phase1 o t args td.fields none (argNames {} td args) tool t.exact) = true := by
        apply phase1_bad_of_undeclared
        rw [List.any_eq_true]
        exact ⟨k, by simp [argNames, mem_sortStrs]; simpa using hk, by simp [hund]⟩
      simp [this]
  intro a h
  cases hc : answerCore {} o t op cl tool args with
  | error n => simp [answer, hc] at h
  | ok a0 =>
    rcases core_nopass_of_bad o t op cl tool args td htool hb a0 hc with hn | ⟨ho, hp⟩
    · rw [answer_of_core_not_ask o t op cl tool args a0 hc (by simp [hn])] at h
      injection h with h; subst h; exact Or.inl hn
    · rw [answer_of_core_not_ask o t op cl tool args a0 hc (by simp [hp])] at h
      injection h with h; subst h; exact Or.inr ho

/-- `_lines`: when no line matches, the value does not pass. -/
theorem lines_go_none (o : Oracle) (t : Table) (v : JVal) (at_ : String) (e : Bool) :
    ∀ (ls : List Line) (i : Nat), (∀ l ∈ ls, matchOne o t l.matcher v (l.exact.getD e) = some false) →
      lines.go o t v at_ e ls i = .error (.deny s!"{at_}: no line allows this value")
  | [], _, _ => by simp [lines.go]
  | l :: rest, i, h => by
    simp only [lines.go, h l (by simp)]
    exact lines_go_none o t v at_ e rest (i + 1) (fun l' hl' => h l' (by simp [hl']))

theorem lines_none (o : Oracle) (t : Table) (ls : List Line) (v : JVal) (at_ : String) (e : Bool)
    (h : ∀ l ∈ ls, matchOne o t l.matcher v (l.exact.getD e) = some false) :
    lines o t ls v at_ e = .error (.deny s!"{at_}: no line allows this value") :=
  lines_go_none o t v at_ e ls 1 h

/-- A field read by its lines: a value that is not a list, whose checks pass, is decided by its lines alone. -/
theorem value_rules (o : Oracle) (t : Table) (v : JVal) (f : Field) (at_ : String) (e ins : Bool)
    (hv : ∀ xs, v ≠ .arr xs) (hl : f.list ≠ .only) (hc : check o v f.checks at_ = none) (hw : f.way = .rules) :
    value o t v f at_ e ins = lines o t f.rules v at_ e := by
  have hl' : (f.list == .only) = false := by simpa using hl
  cases v with
  | arr xs => exact absurd rfl (hv xs)
  | _ => rw [value] <;> simp [hl', hc, hw]

/-- The second loop of `_object`: a field whose value is refused refuses the object, whatever the others asked. -/
theorem phase2_bad (o : Oracle) (t : Table) (kvs : List (String × JVal)) (at_ : String) (e : Bool)
    (name : String) (g : Field) (p : String × JVal) (hp : kvs.find? (fun q => q.1 == name) = some p)
    (hbad : bad (value o t p.2 g s!"{at_}.{name}" (g.exact.getD e) false) = true) :
    ∀ gs : List (String × Field), (name, g) ∈ gs → bad (phase2 o t kvs gs at_ e) = true
  | [], h => by simp at h
  | (n', g') :: rest, h => by
    rw [phase2]
    by_cases heq : (n', g') = (name, g)
    · simp only [Prod.mk.injEq] at heq
      obtain ⟨rfl, rfl⟩ := heq
      split
      · rename_i hnone; rw [hp] at hnone; simp at hnone
      · rename_i p' hp'
        rw [hp] at hp'; injection hp' with hp'; subst hp'
        rw [bad_seqRes]
        revert hbad
        generalize value _ _ _ _ _ _ _ = r
        intro hbad
        cases r with
        | error st => cases st <;> simp
        | ok x => simp at hbad
    · have hr : (name, g) ∈ rest := by
        simp only [List.mem_cons] at h
        rcases h with h | h
        · exact absurd h.symm heq
        · exact h
      have ih := phase2_bad o t kvs at_ e name g p hp hbad rest hr
      split
      · split
        · simp
        · exact ih
      · rw [bad_seqRes, ih]; simp

theorem body_bad_of_phase2 (v : Variant) (o : Oracle) (t : Table) (tool : String) (td : Tool)
    (args : List (String × JVal)) (h : bad (phase2 o t args td.fields tool t.exact) = true) :
    bad (body v o t tool td args) = true := by
  simp only [body, bad_seqRes]
  cases bad (everyLines o t tool (texts (.obj args))) <;> simp only [Bool.true_or, Bool.false_or]
  split
  · simp
  · rw [bad_seqRes (phase1 _ _ _ _ _ _ _ _), h]; simp

/-- T1, a value no line matches: a declared field of the tool, read by lines, with a value that is not a list and
passes its format checks, does not pass when no line matches it (absent a person's opening of that exact action). -/
theorem t1_no_line_matches (o : Oracle) (t : Table) (op : List String) (cl : List (String × List (String × JVal)))
    (tool : String) (args : List (String × JVal)) (td : Tool) (htool : t.tool? tool = some td)
    (name : String) (g : Field) (hg : (name, g) ∈ td.fields) (p : String × JVal)
    (hp : args.find? (fun q => q.1 == name) = some p) (hv : ∀ xs, p.2 ≠ .arr xs) (hl : g.list ≠ .only)
    (hc : check o p.2 g.checks s!"{tool}.{name}" = none) (hw : g.way = .rules)
    (hnone : ∀ l ∈ g.rules, matchOne o t l.matcher p.2 (l.exact.getD (g.exact.getD t.exact)) = some false) :
    ∀ a, answer {} o t op cl tool args = .ok a → a.outcome = .nopass ∨ a.opening = true := by
  have hb : bad (body {} o t tool td args) = true := by
    apply body_bad_of_phase2
    apply phase2_bad o t args tool t.exact name g p hp _ td.fields hg
    rw [value_rules o t p.2 g _ _ false hv hl hc hw, lines_none o t g.rules p.2 _ _ hnone]
    simp
  intro a h
  cases hc : answerCore {} o t op cl tool args with
  | error n => simp [answer, hc] at h
  | ok a0 =>
    rcases core_nopass_of_bad o t op cl tool args td htool hb a0 hc with hn | ⟨ho, hp⟩
    · rw [answer_of_core_not_ask o t op cl tool args a0 hc (by simp [hn])] at h
      injection h with h; subst h; exact Or.inl hn
    · rw [answer_of_core_not_ask o t op cl tool args a0 hc (by simp [hp])] at h
      injection h with h; subst h; exact Or.inr ho

/-! ## T2 order of answers -/

/-- A refusal anywhere in the action (a table-wide line, a field, a record, a condition) wins over every ask: the
action does not pass, whatever the tool's `ask` and the other fields' lines asked. -/
theorem t2_a_refusal_wins (o : Oracle) (t : Table) (op : List String) (cl : List (String × List (String × JVal)))
    (tool : String) (args : List (String × JVal)) (td : Tool) (htool : t.tool? tool = some td)
    (hb : bad (body {} o t tool td args) = true) :
    ∀ a, answer {} o t op cl tool args = .ok a → a.outcome = .nopass ∨ a.opening = true := by
  intro a h
  cases hc : answerCore {} o t op cl tool args with
  | error n => simp [answer, hc] at h
  | ok a0 =>
    rcases core_nopass_of_bad o t op cl tool args td htool hb a0 hc with hn | ⟨ho, hp⟩
    · rw [answer_of_core_not_ask o t op cl tool args a0 hc (by simp [hn])] at h
      injection h with h; subst h; exact Or.inl hn
    · rw [answer_of_core_not_ask o t op cl tool args a0 hc (by simp [hp])] at h
      injection h with h; subst h; exact Or.inr ho

/-- The rules pass an action only when nothing asked: no tool `ask`, no `handoff`, and every part of the body passed
with no ask (or a person's opening of that exact action). -/
theorem t2_pass_means_nothing_asked (o : Oracle) (t : Table) (op : List String)
    (cl : List (String × List (String × JVal))) (tool : String) (args : List (String × JVal)) (a : Answer)
    (h : answerCore {} o t op cl tool args = .ok a) (hp : a.outcome = .pass) :
    a.opening = true ∨ ∃ td, t.tool? tool = some td ∧ td.ask = none ∧ td.handoff = none ∧
      body {} o t tool td args = .ok [] := by
  simp only [answerCore] at h
  split at h
  · simp at h; subst h; simp [no] at hp
  rename_i td htd
  split at h
  · rename_i hf; simp at hf
  split at h
  · injection h with h; subst h; simp [no] at hp
  split at h
  · injection h with h; subst h; simp
  split at h
  · injection h with h; subst h; simp [no] at hp
  simp at h
  split at h
  · simp at h
  · injection h with h; subst h; simp [no] at hp
  · rename_i asks hasks
    split at h
    · injection h with h; subst h; simp at hp
    · rename_i hh
      split at h
      · rename_i hnil
        right
        refine ⟨td, htd, ?_, hh, ?_⟩
        · cases hask : td.ask <;> simp_all
        · cases hask : td.ask <;> simp_all
      · injection h with h; subst h; simp at hp

/-- An ask wins over a pass: with nothing refused, a tool `ask` or any ask of the body sends the action to a person. -/
theorem t2_an_ask_wins_over_a_pass (o : Oracle) (t : Table) (op : List String)
    (cl : List (String × List (String × JVal))) (tool : String) (args : List (String × JVal)) (td : Tool)
    (htool : t.tool? tool = some td) (hcl : cl.any (closes tool args) = false)
    (hop : actionKey tool (.obj args) ∉ op) (hclosed : td.closed = none) (hh : td.handoff = none)
    (asks : List String) (hb : body {} o t tool td args = .ok asks) (hsome : td.ask.isSome ∨ asks ≠ []) :
    ∃ a, answerCore {} o t op cl tool args = .ok a ∧ a.outcome = .ask := by
  simp only [answerCore, htool, hcl, hop, hclosed, hh, hb]
  cases hask : td.ask with
  | some x => simp
  | none =>
    simp only [hask, Option.isSome_none, false_or] at hsome
    cases asks with
    | nil => simp at hsome
    | cons r rest => simp

/-! ## T3 approvals -/

/-- An approval never changes an answer that does not go to a person: a refusal stays a refusal, a pass a pass. -/
theorem t3_an_approval_never_lifts_a_refusal (o : Oracle) (t : Table) (op : List String)
    (cl : List (String × List (String × JVal))) (tool : String) (args : List (String × JVal)) (a : Answer)
    (h : answerCore {} o t op cl tool args = .ok a) (hna : a.outcome ≠ .ask) :
    answer {} o t op cl tool args = .ok a :=
  answer_of_core_not_ask o t op cl tool args a h hna

/-- Nor a handoff: what a person does is never let through to the agent. -/
theorem t3_an_approval_never_lifts_a_handoff (o : Oracle) (t : Table) (op : List String)
    (cl : List (String × List (String × JVal))) (tool : String) (args : List (String × JVal)) (a : Answer)
    (h : answerCore {} o t op cl tool args = .ok a) (hh : a.handoff = true) :
    answer {} o t op cl tool args = .ok a := by
  simp [answer, h, hh]

/-- What an approval lets through: an answer that went to a person, not a handoff, covered by an approval. -/
theorem t3_an_approval_lifts_only_an_ask (o : Oracle) (t : Table) (op : List String)
    (cl : List (String × List (String × JVal))) (tool : String) (args : List (String × JVal)) (a b : Answer)
    (h : answerCore {} o t op cl tool args = .ok a) (hb : answer {} o t op cl tool args = .ok b) (hne : b ≠ a) :
    a.outcome = .ask ∧ a.handoff = false ∧ ∃ n, firstCover {} o tool args t.approvals 1 = some n ∧
      b = { a with outcome := .pass, reason := "", approval := some n, asked := a.reason } := by
  simp only [answer, h] at hb
  split at hb
  · rename_i hc
    split at hb
    · rename_i n hn
      injection hb with hb
      simp at hc
      exact ⟨hc.1.1, hc.1.2, n, hn, hb.symm⟩
    · injection hb with hb; exact absurd hb.symm hne
  · injection hb with hb; exact absurd hb.symm hne

theorem firstCover_mem (o : Oracle) (tool : String) (args : List (String × JVal)) :
    ∀ (aps : List Approval) (i n : Nat), firstCover {} o tool args aps i = some n →
      ∃ ap ∈ aps, covers {} o tool args ap = true
  | [], _, _, h => by simp [firstCover] at h
  | ap :: rest, i, n, h => by
    simp only [firstCover] at h
    split at h
    · exact ⟨ap, by simp, by assumption⟩
    · obtain ⟨ap', hm, hc⟩ := firstCover_mem o tool args rest (i + 1) n h
      exact ⟨ap', by simp [hm], hc⟩

/-- An approval covers an action only through values equal to the approved ones as JSON values. -/
theorem t3_covers_as_json_values (o : Oracle) (tool : String) (args : List (String × JVal)) (ap : Approval)
    (h : covers {} o tool args ap = true) :
    ap.tool = tool ∧ ∀ p ∈ ap.fields, ∃ x, lookup args p.1 = some x ∧ same x p.2 = true := by
  simp only [covers, Bool.and_eq_true, beq_iff_eq, List.all_eq_true] at h
  refine ⟨h.1.1, fun p hp => ?_⟩
  have := h.1.2 p hp
  split at this
  · rename_i x hx; exact ⟨x, hx, by simpa using this⟩
  · simp at this

theorem same_bool_left (b : Bool) (w : JVal) (h : same (.bool b) w = true) : w = .bool b := by
  cases w <;> simp_all [same]

/-- `1` never covers `true`, nor `true` `1`: an approval covers only the very values the person approved. -/
theorem t3_one_never_covers_true (o : Oracle) (tool : String) (args : List (String × JVal)) (ap : Approval)
    (k : String) (hk : (k, .int 1) ∈ ap.fields) (ha : lookup args k = some (.bool true)) :
    covers {} o tool args ap = false := by
  cases hc : covers {} o tool args ap with
  | false => rfl
  | true =>
    obtain ⟨_, h⟩ := t3_covers_as_json_values o tool args ap hc
    obtain ⟨x, hx, hs⟩ := h _ hk
    rw [ha] at hx; injection hx with hx; subst hx
    simp [same] at hs

/-! ## T4 fail closed -/

/-- A table that does not validate, or is not a table, lets nothing through and changes no state. -/
theorem t4_an_unreadable_table_lets_nothing_through (o : Oracle) (p : Parsed) (hp : ∀ t, p ≠ .ok t)
    (tool : String) (asked : List (String × JVal)) (s : MState) :
    (decide o p tool asked s).1.outcome = .nopass ∧ (decide o p tool asked s).2 = s := by
  cases p with
  | ok t => exact absurd rfl (hp t)
  | _ => simp [decide]

theorem reqs_bad (v : Variant) (o : Oracle) (t : Table) (tool : String) (args : List (String × JVal)) (r : Req) :
    ∀ (rs : List Req) (i : Nat), r ∈ rs → (∀ j, bad (reqCheck v o t tool args j r) = true) →
      bad (reqs v o t tool args rs i) = true
  | [], _, h, _ => by simp at h
  | r' :: rest, i, h, hb => by
    simp only [reqs, bad_seqRes]
    simp only [List.mem_cons] at h
    rcases h with h | h
    · subst h; simp [hb i]
    · simp [reqs_bad v o t tool args r rest (i + 1) h hb]

theorem body_bad_of_reqs (v : Variant) (o : Oracle) (t : Table) (tool : String) (td : Tool)
    (args : List (String × JVal)) (h : bad (reqs v o t tool args td.requires 1) = true) :
    bad (body v o t tool td args) = true := by
  simp only [body, bad_seqRes, h]
  simp

/-- A record the tool requires that is not there, a company system that does not answer, a record that is not an
object, or an action that does not name the record: nothing passes. -/
theorem t4_a_missing_record_lets_nothing_through (o : Oracle) (t : Table) (op : List String)
    (cl : List (String × List (String × JVal))) (tool : String) (args : List (String × JVal)) (td : Tool)
    (htool : t.tool? tool = some td) (r : Req) (hr : r ∈ td.requires)
    (hrec : ∀ k, lookup args r.key = some k → ∀ rec, o.record r.record k ≠ .found (.obj rec)) :
    ∀ a, answer {} o t op cl tool args = .ok a → a.outcome = .nopass ∨ a.opening = true := by
  apply t2_a_refusal_wins o t op cl tool args td htool
  apply body_bad_of_reqs
  apply reqs_bad {} o t tool args r td.requires 1 hr
  intro j
  simp only [reqCheck]
  split
  · simp
  · rename_i k hk
    have hne := hrec k hk
    split
    · simp
    · rename_i rec hf; exact absurd hf (hne rec)
    · simp

/-- A line that cannot be read (an `expr` with no answer) never lets a value through: lines pass a value only when
one of them matched it. -/
theorem t4_lines_pass_only_on_a_match (o : Oracle) (t : Table) (v : JVal) (at_ : String) (e : Bool) :
    ∀ (ls : List Line) (i : Nat) (asks : List String), lines.go o t v at_ e ls i = .ok asks →
      ∃ l ∈ ls, matchOne o t l.matcher v (l.exact.getD e) = some true
  | [], _, _, h => by simp [lines.go] at h
  | l :: rest, i, asks, h => by
    simp only [lines.go] at h
    split at h
    · simp at h
    · obtain ⟨l', hl', hm⟩ := t4_lines_pass_only_on_a_match o t v at_ e rest (i + 1) asks h
      exact ⟨l', by simp [hl'], hm⟩
    · rename_i hm; exact ⟨l, by simp, hm⟩

/-- A condition that does not hold or cannot be read, and does not ask, refuses the action. -/
theorem t4_conds_bad (o : Oracle) (tool : String) (args : List (String × JVal)) :
    ∀ (cs : List Cond) (i : Nat) (c : Cond) (j : Nat), cs[j]? = some c → c.ask = false →
      (match o.cond tool (i + j) (.obj args) with | .yes => false | _ => true) = true →
      bad (conds o tool args cs i) = true
  | [], _, _, _, h, _, _ => by simp at h
  | c' :: rest, i, c, j, h, hask, hno => by
    cases j with
    | zero =>
      simp at h; subst h
      simp only [conds]
      revert hno
      cases o.cond tool i (.obj args) <;> simp [hask]
    | succ j =>
      simp at h
      have ih := t4_conds_bad o tool args rest (i + 1) c j h hask (by rw [show i + 1 + j = i + (j + 1) by omega]; exact hno)
      simp only [conds]
      split
      · exact ih
      · split
        · rw [bad_seqRes, ih]; simp
        · simp

/-! ## T5 revocation -/

/-- A closing applies to the very next action it names, before any opening. -/
theorem t5_a_closing_comes_before_any_opening (o : Oracle) (t : Table) (op : List String)
    (cl : List (String × List (String × JVal))) (tool : String) (args : List (String × JVal)) (td : Tool)
    (htool : t.tool? tool = some td) (hcl : cl.any (closes tool args) = true) :
    answer {} o t op cl tool args = .ok (no s!"{tool}: closed by a person") := by
  apply answer_of_core_not_ask
  · simp [answerCore, htool, hcl]
  · simp [no]

/-- An opening is read only by its key: without it, the rules alone decide the very next identical call. -/
theorem t5_without_its_opening_the_rules_decide (o : Oracle) (t : Table) (op : List String)
    (cl : List (String × List (String × JVal))) (tool : String) (args : List (String × JVal))
    (hop : actionKey tool (.obj args) ∉ op) :
    answer {} o t op cl tool args = answer {} o t [] cl tool args := by
  simp [answer, answerCore, hop]

theorem core_opening_mem (o : Oracle) (t : Table) (op : List String) (cl : List (String × List (String × JVal)))
    (tool : String) (args : List (String × JVal)) (a : Answer) (h : answerCore {} o t op cl tool args = .ok a)
    (ho : a.opening = true) : actionKey tool (.obj args) ∈ op ∧ a.outcome = .pass := by
  simp only [answerCore] at h
  split at h
  · simp at h; subst h; simp [no] at ho
  split at h
  · rename_i hf; simp at hf
  split at h
  · injection h with h; subst h; simp [no] at ho
  split at h
  · injection h with h; subst h; exact ⟨by assumption, rfl⟩
  split at h
  · injection h with h; subst h; simp [no] at ho
  simp at h
  split at h
  · simp at h
  · injection h with h; subst h; simp [no] at ho
  · split at h
    · injection h with h; subst h; simp at ho
    · split at h <;> (injection h with h; subst h; simp at ho)

theorem answer_opening_mem (o : Oracle) (t : Table) (op : List String) (cl : List (String × List (String × JVal)))
    (tool : String) (args : List (String × JVal)) (a : Answer) (h : answer {} o t op cl tool args = .ok a)
    (ho : a.opening = true) : actionKey tool (.obj args) ∈ op ∧ a.outcome = .pass := by
  cases hc : answerCore {} o t op cl tool args with
  | error n => simp [answer, hc] at h
  | ok a0 =>
    simp only [answer, hc] at h
    split at h
    · rename_i hcond
      split at h
      · injection h with h; subst h
        have := core_opening_mem o t op cl tool args a0 hc (by simpa using ho)
        simp at hcond; rw [this.2] at hcond; simp at hcond
      · injection h with h; subst h; exact core_opening_mem o t op cl tool args _ hc ho
    · injection h with h; subst h; exact core_opening_mem o t op cl tool args _ hc ho

theorem mem_dset (d : List (String × String)) (k v : String) : k ∈ (dset d k v).map (·.1) := by
  unfold dset
  split
  · rename_i hk
    rw [List.any_eq_true] at hk
    obtain ⟨p, hp, hpk⟩ := hk
    simp only [List.map_map, List.mem_map, Function.comp]
    exact ⟨p, hp, by simp at hpk; simp [hpk]⟩
  · simp

/-- An action that passed by an opening spends it: its key leaves `one_shot` once, and it is held until the company's
system says the action ran (`ran`) or did not (`release`). -/
theorem t5_an_opening_is_spent (o : Oracle) (t : Table) (tool : String) (asked : List (String × JVal)) (s : MState)
    (h : (decide o (.ok t) tool asked s).1.opening = true) :
    (decide o (.ok t) tool asked s).2.opened = s.opened.erase (actionKey tool (.obj (plain asked))) ∧
    actionKey tool (.obj (plain asked)) ∈ (decide o (.ok t) tool asked s).2.held.map (·.1) := by
  unfold decide at h ⊢
  cases ha : answer {} o t s.norm.opened s.norm.closings tool (plain asked) with
  | error n => simp [ha] at h
  | ok a =>
    simp only [ha] at h ⊢
    have hb : (a.outcome == .pass && a.opening && Decidable.decide (actionKey tool (.obj (plain asked)) ∈ s.norm.opened))
        = true := by
      by_cases hc : (a.outcome == .pass && a.opening && Decidable.decide (actionKey tool (.obj (plain asked)) ∈ s.norm.opened))
        = true
      · exact hc
      · simp only [hc] at h
        have := answer_opening_mem o t _ _ tool _ a ha (by simpa using h)
        simp [this.1, this.2, (by simpa using h : a.opening = true)] at hc
    simp only [hb, if_true]
    exact ⟨by simp [MState.norm], by simp [MState.norm, mem_dset]⟩

/-- A standing approval taken out of the table no longer covers the next identical call: with no approvals the answer
is the rules' own. -/
theorem t5_an_approval_withdrawn (o : Oracle) (t : Table) (op : List String)
    (cl : List (String × List (String × JVal))) (tool : String) (args : List (String × JVal))
    (h : t.approvals = []) :
    answer {} o t op cl tool args = answerCore {} o t op cl tool args := by
  simp only [answer, h]
  split <;> simp_all

/-! ## T6 never changes a value -/

/-- The decision records the action's arguments as they were given (the reserved fields of the old engine aside). -/
theorem t6_the_arguments_are_recorded_as_given (o : Oracle) (p : Parsed) (tool : String)
    (asked : List (String × JVal)) (s : MState) :
    (decide o p tool asked s).1.args = plain asked := by
  simp only [decide]
  split
  · split
    · rfl
    · split <;> rfl
  · rfl

/-- A text is never equal to a number, true, false or null: text operands (and sets of texts) never match a value
that is not a text (`"500"` is not `500`). -/
theorem t6_a_text_never_matches_a_non_text (o : Oracle) (t : Table) (op : Op) (ops : List Operand) (v : JVal)
    (e : Bool) (hv : v.isStr = false) (hops : ∀ x ∈ ops, (∃ s, x = .text s) ∨ (∃ n, x = .set n)) :
    matchOne o t (.text op ops) v e = some false := by
  have hnolist : ops.any (isList o v) = false := by
    rw [List.any_eq_false]; intro x hx
    rcases hops x hx with ⟨s, rfl⟩ | ⟨n, rfl⟩ <;> simp [isList]
  have hany : (expand t ops).any (litHit v) = false := by
    rw [List.any_eq_false]; intro x hx
    simp only [expand, List.mem_flatMap] at hx
    obtain ⟨y, hy, hxy⟩ := hx
    rcases hops y hy with ⟨s, rfl⟩ | ⟨n, rfl⟩
    · simp at hxy; subst hxy; simp [litHit]
    · simp at hxy; obtain ⟨_, _, rfl⟩ := hxy; simp [litHit]
  simp only [matchOne, hnolist, Bool.and_false, Bool.false_eq_true, if_false]
  cases v with
  | str s => simp [JVal.isStr] at hv
  | _ => simp [hany]

end Gate
