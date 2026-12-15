import Gate.Theorems
/-
T7: the outcome and the reason do not depend on the order in which the agent wrote the keys of its arguments.
Proven for the action's own keys; the order inside nested objects is covered by
differential testing (the generator shuffles the keys of every object at every depth).
-/
namespace Gate

theorem strLe_iff (a b : String) : strLe a b = true ↔ a ≤ b := by
  simp [strLe, Std.not_lt]

theorem sortStrs_perm {xs ys : List String} (h : xs.Perm ys) : sortStrs xs = sortStrs ys := by
  unfold sortStrs
  apply List.Perm.eq_of_pairwise (le := fun a b => strLe a b = true)
  · intro a b _ _ h1 h2
    exact Std.le_antisymm ((strLe_iff a b).1 h1) ((strLe_iff b a).1 h2)
  · exact List.pairwise_mergeSort (fun a b c h1 h2 => by
      rw [strLe_iff] at *; exact Std.le_trans h1 h2) (fun a b => by
      rcases Std.le_total (a := a) (b := b) with h | h <;> simp [(strLe_iff _ _).2 h]) _
  · exact List.pairwise_mergeSort (fun a b c h1 h2 => by
      rw [strLe_iff] at *; exact Std.le_trans h1 h2) (fun a b => by
      rcases Std.le_total (a := a) (b := b) with h | h <;> simp [(strLe_iff _ _).2 h]) _
  · exact (List.mergeSort_perm _ _).trans (h.trans (List.mergeSort_perm _ _).symm)

/-- In a list whose keys are distinct, two entries with the same key are the same entry. -/
theorem eq_of_key {β : Type} : ∀ (l : List (String × β)) (p q : String × β), (l.map (·.1)).Nodup →
    p ∈ l → q ∈ l → p.1 = q.1 → p = q
  | [], _, _, _, hp, _, _ => by simp at hp
  | a :: rest, p, q, hnd, hp, hq, hpq => by
    simp only [List.map_cons, List.nodup_cons] at hnd
    simp only [List.mem_cons] at hp hq
    rcases hp with rfl | hp <;> rcases hq with rfl | hq
    · rfl
    · exact absurd (hpq ▸ List.mem_map_of_mem (f := (·.1)) hq) hnd.1
    · exact absurd (hpq.symm ▸ List.mem_map_of_mem (f := (·.1)) hp) hnd.1
    · exact eq_of_key rest p q hnd.2 hp hq hpq

theorem find_perm {kvs kvs' : List (String × JVal)} (hp : kvs.Perm kvs') (hnd : (kvs.map (·.1)).Nodup)
    (n : String) : kvs.find? (fun p => p.1 == n) = kvs'.find? (fun p => p.1 == n) := by
  cases h1 : kvs.find? (fun p => p.1 == n) with
  | none =>
    cases h2 : kvs'.find? (fun p => p.1 == n) with
    | none => rfl
    | some q =>
      have hq := hp.symm.subset (List.mem_of_find?_eq_some h2)
      exact absurd (List.find?_some h2) (List.find?_eq_none.1 h1 q hq)
  | some p =>
    cases h2 : kvs'.find? (fun p => p.1 == n) with
    | none =>
      have hp' := hp.subset (List.mem_of_find?_eq_some h1)
      exact absurd (List.find?_some h1) (List.find?_eq_none.1 h2 p hp')
    | some q =>
      have hpm := List.mem_of_find?_eq_some h1
      have hqm := hp.symm.subset (List.mem_of_find?_eq_some h2)
      have e1 := List.find?_some h1
      have e2 := List.find?_some h2
      simp at e1 e2
      rw [eq_of_key kvs p q hnd hpm hqm (by rw [e1, e2])]

theorem lookup_perm {kvs kvs' : List (String × JVal)} (hp : kvs.Perm kvs') (hnd : (kvs.map (·.1)).Nodup)
    (n : String) : lookup kvs n = lookup kvs' n := by
  simp only [lookup, find_perm hp hnd n]

theorem canonEntries_eq (ascii : Bool) : ∀ kvs : List (String × JVal),
    canon.canonEntries ascii kvs = kvs.map (fun p => (p.1, canon ascii p.2))
  | [] => rfl
  | (k, v) :: rest => by simp [canon.canonEntries, canonEntries_eq ascii rest]

theorem canon_obj_perm (ascii : Bool) {kvs kvs' : List (String × JVal)} (hp : kvs.Perm kvs')
    (hnd : (kvs.map (·.1)).Nodup) : canon ascii (.obj kvs) = canon ascii (.obj kvs') := by
  simp only [canon, canonEntries_eq]
  have hnd' : ((kvs.map (fun p => (p.1, canon ascii p.2))).map (·.1)).Nodup := by
    rw [List.map_map]; exact hnd
  have htr : ∀ (a b c : String × String), strLe a.1 b.1 = true → strLe b.1 c.1 = true → strLe a.1 c.1 = true := by
    intro a b c h1 h2; rw [strLe_iff] at *; exact Std.le_trans h1 h2
  have htot : ∀ (a b : String × String), (strLe a.1 b.1 || strLe b.1 a.1) = true := by
    intro a b; rcases Std.le_total (a := a.1) (b := b.1) with h | h <;> simp [(strLe_iff _ _).2 h]
  have hs : (kvs.map (fun p => (p.1, canon ascii p.2))).mergeSort (fun a b => strLe a.1 b.1)
      = (kvs'.map (fun p => (p.1, canon ascii p.2))).mergeSort (fun a b => strLe a.1 b.1) := by
    apply List.Perm.eq_of_pairwise (le := fun a b => strLe a.1 b.1 = true)
    · intro a b ha hb h1 h2
      have hk : a.1 = b.1 := Std.le_antisymm ((strLe_iff _ _).1 h1) ((strLe_iff _ _).1 h2)
      have ha' := (List.mergeSort_perm _ _).subset ha
      have hb' := ((List.mergeSort_perm _ _).trans ((hp.map _).symm)).subset hb
      exact eq_of_key _ a b hnd' ha' hb' hk
    · exact List.pairwise_mergeSort htr htot _
    · exact List.pairwise_mergeSort htr htot _
    · exact (List.mergeSort_perm _ _).trans ((hp.map _).trans (List.mergeSort_perm _ _).symm)
  rw [hs]

section congr
variable (o : Oracle) (t : Table) {kvs kvs' : List (String × JVal)}
  (hf : ∀ n, kvs.find? (fun p => p.1 == n) = kvs'.find? (fun p => p.1 == n))
include hf
set_option linter.unusedSectionVars false

theorem lookup_congr (n : String) : lookup kvs n = lookup kvs' n := by simp only [lookup, hf n]

theorem get_congr (n : String) : (JVal.obj kvs).get? n = (JVal.obj kvs').get? n := by
  simp only [JVal.get?, hf n]

theorem textsOf_congr : ∀ ks : List String, textsOf kvs ks = textsOf kvs' ks
  | [] => by rw [textsOf, textsOf]
  | k :: rest => by
    have ih := textsOf_congr rest
    have hk := hf k
    rw [textsOf, textsOf]
    split
    · rename_i p h1
      rw [hk] at h1
      rw [ih]; split <;> simp_all
    · rename_i h1
      rw [hk] at h1
      rw [ih]; split <;> simp_all

theorem present_congr (g : Option (List (List String))) (at_ : String) :
    present g (.obj kvs) at_ = present g (.obj kvs') at_ := by
  have hh : ∀ name : String,
      ((name.splitOn ".").foldl (fun cur part => cur.bind (fun x => x.get? part)) (some (JVal.obj kvs))).isSome
      = ((name.splitOn ".").foldl (fun cur part => cur.bind (fun x => x.get? part)) (some (JVal.obj kvs'))).isSome := by
    intro name
    cases name.splitOn "." with
    | nil => rfl
    | cons p rest => simp only [List.foldl_cons, Option.bind_some, get_congr hf p]
  simp only [present, hh]

theorem phase1_congr (fs : List (String × Field)) (at_ : String) (e : Bool) :
    ∀ names : List String, phase1 o t kvs fs none names at_ e = phase1 o t kvs' fs none names at_ e
  | [] => by rw [phase1, phase1]
  | n :: rest => by
    have ih := phase1_congr fs at_ e rest
    rw [phase1, phase1]
    split <;> simp_all

theorem phase2_congr (at_ : String) (e : Bool) :
    ∀ gs : List (String × Field), phase2 o t kvs gs at_ e = phase2 o t kvs' gs at_ e
  | [] => by rw [phase2, phase2]
  | (name, g) :: rest => by
    have ih := phase2_congr at_ e rest
    have hn := hf name
    rw [phase2, phase2]
    split
    · rename_i h1
      rw [hn] at h1
      rw [ih]
      revert h1
      cases List.find? (fun p => p.fst == name) kvs' <;> intro h1 <;> simp_all
    · rename_i p h1
      rw [hn] at h1
      rw [ih]
      revert h1
      cases List.find? (fun p => p.fst == name) kvs' <;> intro h1 <;> simp_all

theorem reqs_congr (v : Variant) (tool : String) :
    ∀ (rs : List Req) (i : Nat), reqs v o t tool kvs rs i = reqs v o t tool kvs' rs i
  | [], _ => rfl
  | r :: rest, i => by
    simp only [reqs, reqCheck, lookup_congr hf, reqs_congr v tool rest (i + 1)]

end congr

theorem conds_congr (o : Oracle) (tool : String) {kvs kvs' : List (String × JVal)}
    (hc : ∀ i, o.cond tool i (.obj kvs) = o.cond tool i (.obj kvs')) :
    ∀ (cs : List Cond) (i : Nat), conds o tool kvs cs i = conds o tool kvs' cs i
  | [], _ => rfl
  | c :: rest, i => by simp only [conds, hc i, conds_congr o tool hc rest (i + 1)]

/-- T7: the outcome and the reason do not depend on the order of the action's keys. The company's answers to a
condition read the arguments as a JSON object, whatever its key order (the opaque checks' assumption). -/
theorem t7_the_order_of_the_keys_does_not_matter (o : Oracle) (t : Table) (op : List String)
    (cl : List (String × List (String × JVal))) (tool : String) {args args' : List (String × JVal)}
    (hp : args.Perm args') (hnd : (args.map (·.1)).Nodup)
    (hc : ∀ i, o.cond tool i (.obj args) = o.cond tool i (.obj args')) :
    answer {} o t op cl tool args = answer {} o t op cl tool args' := by
  have hf := find_perm hp hnd
  have hl := lookup_congr hf
  have hkeys : sortStrs (args.map (·.1)) = sortStrs (args'.map (·.1)) := sortStrs_perm (hp.map _)
  have htexts : texts (.obj args) = texts (.obj args') := by
    rw [texts, texts]; simp only [hkeys, textsOf_congr hf]
  have hbody : ∀ td, body {} o t tool td args = body {} o t tool td args' := by
    intro td
    simp only [body, htexts, present_congr hf, argNames, hkeys, phase1_congr o t hf, phase2_congr o t hf,
      reqs_congr o t hf, conds_congr o tool hc]
    rfl
  have hkey : actionKey tool (.obj args) = actionKey tool (.obj args') := by
    simp only [actionKey, canon_obj_perm true hp hnd]
  have hcl : ∀ c, closes tool args c = closes tool args' c := by
    intro c; simp only [closes, hl]
  have hcov : ∀ ap, covers {} o tool args ap = covers {} o tool args' ap := by
    intro ap; simp only [covers, hl]
  have hfc : ∀ aps i, firstCover {} o tool args aps i = firstCover {} o tool args' aps i := by
    intro aps; induction aps with
    | nil => intro i; rfl
    | cons a rest ih => intro i; simp only [firstCover, hcov, ih]
  have hcore : answerCore {} o t op cl tool args = answerCore {} o t op cl tool args' := by
    have hcl' : closes tool args = closes tool args' := funext hcl
    simp only [answerCore, hkey, hcl', hbody]
  simp only [answer, hcore, hfc]

end Gate
