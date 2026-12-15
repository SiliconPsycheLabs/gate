import Gate.KeyOrder
/-
Non-vacuity: each theorem is false on a deliberately broken variant of the model. Each check
below takes the theorem's statement, instantiated with the broken variant in place of the faithful model, and shows
a concrete table and action on which it fails. The concrete cases are evaluated with `native_decide` (the compiled
model): these are checks that the broken variants misbehave, not proofs of the theorems, which do not use it.
-/
namespace Gate.NonVacuity
open Gate

instance {ε α : Type} [DecidableEq ε] [DecidableEq α] : DecidableEq (Except ε α) := fun a b =>
  match a, b with
  | .ok x, .ok y => if h : x = y then isTrue (h ▸ rfl) else isFalse (by intro e; cases e; exact h rfl)
  | .error x, .error y => if h : x = y then isTrue (h ▸ rfl) else isFalse (by intro e; cases e; exact h rfl)
  | .ok _, .error _ => isFalse (by intro e; cases e)
  | .error _, .ok _ => isFalse (by intro e; cases e)

def o0 : Oracle where
  fold s := s
  blank s := s.isEmpty
  iso _ := none
  celOk _ := false
  patternOk _ := false
  strCheck _ _ _ := none
  multipleOf _ _ := false
  expr _ _ := none
  cond _ _ _ := .yes
  record _ _ := .absent
  listed _ _ := false
  clock := none

def anyF : Field := .mk .any [] [] none [] false none none .no none none false {} none
def rulesF (ls : List Line) : Field := .mk .rules ls [] none [] false none none .no none none false {} none
def denyEq (s : String) : Line := { word := .deny, matcher := .text .equals [.text s], exact := none, els := none }
def allowEq (s : String) : Line := { word := .allow, matcher := .text .equals [.text s], exact := none, els := none }

def tool0 (fields : List (String × Field)) : Tool :=
  { fields, present := none, requires := [], conditions := [], ask := none, closed := none, handoff := none,
    openedBy := none }

def table0 (tools : List (String × Tool)) (approvals : List Approval := []) : Table :=
  { exact := false, sets := [], every := [], tools, approvals }

def outc : Except String Answer → Option Outcome
  | .ok a => some a.outcome
  | .error _ => none

def opening? : Except String Answer → Bool
  | .ok a => a.opening
  | .error _ => false

/-- T1 (unknown tool), broken by `unknownToolPasses`. -/
theorem t1_unknown_tool_not_vacuous :
    ¬ ∀ (o : Oracle) (t : Table) op cl tool args, t.tool? tool = none →
      answer { unknownToolPasses := true } o t op cl tool args = .ok (no s!"the tool {tool} is not in the table") := by
  intro h
  have := congrArg outc (h o0 (table0 []) [] [] "x" [] rfl)
  revert this; native_decide

/-- T1 (undeclared argument), broken by `ignoreUndeclared`. -/
theorem t1_undeclared_argument_not_vacuous :
    ¬ ∀ (o : Oracle) (t : Table) op cl tool args td, t.tool? tool = some td →
      ∀ k ∈ args.map (·.1), (td.fields.find? (fun p => p.1 == k)).isSome = false →
      ∀ a, answer { ignoreUndeclared := true } o t op cl tool args = .ok a → a.outcome = .nopass ∨ a.opening = true := by
  intro h
  have := h o0 (table0 [("t", tool0 [("a", anyF)])]) [] [] "t" [("b", .int 1)] (tool0 [("a", anyF)]) rfl "b"
    (by simp) (by native_decide)
  have hb : answer { ignoreUndeclared := true } o0 (table0 [("t", tool0 [("a", anyF)])]) [] [] "t" [("b", .int 1)]
      = .ok { outcome := .pass, reason := "" } := by native_decide
  have := this _ hb
  simp at this

/-- T2 (a refusal wins over every ask), broken by `askBeatsDeny`. -/
theorem t2_a_refusal_wins_not_vacuous :
    ¬ ∀ (o : Oracle) (t : Table) op cl tool args td, t.tool? tool = some td →
      bad (body {} o t tool td args) = true →
      ∀ a, answer { askBeatsDeny := true } o t op cl tool args = .ok a → a.outcome = .nopass ∨ a.opening = true := by
  intro h
  let td : Tool := { tool0 [("a", rulesF [denyEq "z"])] with ask := some "check" }
  have := h o0 (table0 [("t", td)]) [] [] "t" [("a", .str "z")] td rfl (by native_decide)
  have hb : answer { askBeatsDeny := true } o0 (table0 [("t", td)]) [] [] "t" [("a", .str "z")]
      = .ok { outcome := .ask, reason := "t: check" } := by native_decide
  have := this _ hb
  simp at this

/-- T3 (an approval never lifts a refusal), broken by `approvalLiftsRefusal`. -/
theorem t3_never_lifts_a_refusal_not_vacuous :
    ¬ ∀ (o : Oracle) (t : Table) op cl tool args (a : Answer),
      answerCore { approvalLiftsRefusal := true } o t op cl tool args = .ok a → a.outcome ≠ .ask →
      answer { approvalLiftsRefusal := true } o t op cl tool args = .ok a := by
  intro h
  let t := table0 [("t", { tool0 [("a", anyF)] with closed := some "shut" })]
    [{ tool := "t", fields := [("a", .str "z")], untilT := none }]
  have hc : answerCore { approvalLiftsRefusal := true } o0 t [] [] "t" [("a", .str "z")] = .ok (no "t: shut") := by
    native_decide
  have := congrArg outc (h o0 t [] [] "t" [("a", .str "z")] _ hc (by simp [no]))
  revert this; native_decide

/-- T3 (`1` never covers `true`), broken by `looseEquality`, the Python equality of the engine before 4.20.0. -/
theorem t3_one_never_covers_true_not_vacuous :
    ¬ ∀ (o : Oracle) tool args (ap : Approval) k, (k, .int 1) ∈ ap.fields → lookup args k = some (.bool true) →
      covers { looseEquality := true } o tool args ap = false := by
  intro h
  have := h o0 "t" [("a", .bool true)] { tool := "t", fields := [("a", .int 1)], untilT := none } "a" (by simp) rfl
  revert this; native_decide

/-- T4 (a missing record lets nothing through), broken by `absentRecordPasses`. -/
theorem t4_missing_record_not_vacuous :
    ¬ ∀ (o : Oracle) (t : Table) op cl tool args td, t.tool? tool = some td → ∀ r ∈ td.requires,
      (∀ k, lookup args r.key = some k → ∀ rec, o.record r.record k ≠ .found (.obj rec)) →
      ∀ a, answer { absentRecordPasses := true } o t op cl tool args = .ok a → a.outcome = .nopass ∨ a.opening = true := by
  intro h
  let r : Req := { record := "invoice", key := "k", check := none, exact := none, els := none }
  let td : Tool := { tool0 [("k", anyF)] with requires := [r] }
  have := h o0 (table0 [("t", td)]) [] [] "t" [("k", .str "1")] td rfl r (by simp [td])
    (by intro k _ rec; simp [o0])
  have hb : answer { absentRecordPasses := true } o0 (table0 [("t", td)]) [] [] "t" [("k", .str "1")]
      = .ok { outcome := .pass, reason := "" } := by native_decide
  have := this _ hb
  simp at this

/-- T5 (a closing comes before any opening), broken by `openingBeforeClosing`. -/
theorem t5_closing_first_not_vacuous :
    ¬ ∀ (o : Oracle) (t : Table) op cl tool args td, t.tool? tool = some td → cl.any (closes tool args) = true →
      answer { openingBeforeClosing := true } o t op cl tool args = .ok (no s!"{tool}: closed by a person") := by
  intro h
  let args : List (String × JVal) := [("a", .str "z")]
  have := congrArg outc (h o0 (table0 [("t", tool0 [("a", anyF)])]) [actionKey "t" (.obj args)] [("t", args)] "t" args
    (tool0 [("a", anyF)]) rfl (by native_decide))
  revert this; native_decide

/-- T7 (the order of the keys does not matter), broken by `unsortedKeys`: the reason names the first undeclared key
in the order the agent wrote them (the defect fixed in engine 4.20.0). -/
theorem t7_key_order_not_vacuous :
    ¬ ∀ (o : Oracle) (t : Table) op cl tool (args args' : List (String × JVal)), args.Perm args' →
      (args.map (·.1)).Nodup → (∀ i, o.cond tool i (.obj args) = o.cond tool i (.obj args')) →
      answer { unsortedKeys := true } o t op cl tool args = answer { unsortedKeys := true } o t op cl tool args' := by
  intro h
  have := h o0 (table0 [("t", tool0 [])]) [] [] "t" [("b", .int 1), ("a", .int 1)] [("a", .int 1), ("b", .int 1)]
    (List.Perm.swap _ _ _) (by native_decide) (fun _ => rfl)
  revert this; native_decide

/-- T6: the hypothesis that the operands are texts is needed: a number operand does match a number. -/
example : matchOne o0 (table0 []) (.text .equals [.lit (.int 500)]) (.int 500) false = some true := by native_decide
example : matchOne o0 (table0 []) (.text .equals [.text "500"]) (.int 500) false = some false := by native_decide

end Gate.NonVacuity
