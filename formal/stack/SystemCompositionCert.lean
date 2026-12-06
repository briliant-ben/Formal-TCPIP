/- Auto-generated & machine-checked cross-module FIFO event-bus composition certificate.
   Source SHA-256: f5db2f427559b254def9015121328597827b88281eeac53013b5dcb7f98f9d80
-/
namespace SystemCompositionCert

def systemJsonSha256 : String := "f5db2f427559b254def9015121328597827b88281eeac53013b5dcb7f98f9d80"
def nodeCount : Nat := 122
def edgeCount : Nat := 164
def maxRank : Nat := 15
def maxFanout : Nat := 3

def edges : List (Nat × Nat) := [
  (0, 75), (1, 75), (2, 75), (3, 77), (3, 78), (4, 77), (5, 77), (5, 78),
  (6, 76), (6, 77), (6, 78), (7, 78), (8, 78), (9, 78), (10, 78), (11, 80),
  (11, 81), (12, 80), (12, 81), (13, 81), (14, 79), (14, 81), (15, 81), (16, 84),
  (16, 85), (17, 82), (17, 85), (18, 82), (18, 83), (19, 82), (19, 84), (21, 93),
  (23, 87), (23, 91), (23, 92), (24, 87), (25, 87), (26, 87), (27, 87), (27, 93),
  (28, 86), (28, 87), (28, 88), (28, 89), (28, 90), (28, 91), (28, 92), (28, 93),
  (29, 94), (29, 95), (30, 94), (30, 95), (32, 95), (33, 97), (34, 96), (35, 105),
  (38, 108), (39, 102), (39, 106), (39, 107), (40, 99), (40, 100), (40, 106), (40, 107),
  (40, 108), (41, 103), (41, 105), (41, 108), (42, 102), (43, 102), (44, 102), (45, 102),
  (46, 108), (47, 98), (47, 99), (47, 100), (47, 101), (47, 104), (47, 106), (47, 107),
  (47, 108), (48, 105), (49, 108), (50, 110), (51, 109), (52, 111), (52, 112), (53, 111),
  (53, 112), (55, 112), (56, 113), (57, 113), (58, 113), (59, 115), (59, 119), (60, 119),
  (61, 119), (62, 119), (63, 119), (64, 119), (65, 119), (66, 114), (66, 115), (66, 116),
  (66, 117), (66, 118), (66, 119), (67, 119), (68, 115), (68, 119), (69, 119), (70, 115),
  (70, 119), (71, 115), (72, 121), (73, 121), (74, 120), (76, 22), (77, 22), (78, 27),
  (79, 35), (80, 36), (81, 45), (83, 19), (85, 27), (85, 45), (86, 0), (87, 1),
  (88, 33), (89, 31), (90, 47), (91, 26), (91, 65), (91, 66), (92, 6), (92, 18),
  (92, 25), (92, 74), (94, 20), (95, 27), (96, 24), (97, 23), (98, 40), (99, 50),
  (100, 54), (101, 56), (102, 57), (103, 15), (104, 41), (106, 44), (106, 65), (106, 66),
  (107, 14), (107, 18), (107, 43), (107, 74), (109, 42), (110, 39), (111, 37), (112, 46),
  (119, 27), (119, 45), (121, 27), (121, 45)
]

def rankOf : Nat → Nat
  | 0 => 1
  | 1 => 1
  | 2 => 1
  | 3 => 5
  | 4 => 2
  | 5 => 5
  | 6 => 5
  | 7 => 5
  | 8 => 5
  | 9 => 5
  | 10 => 5
  | 11 => 5
  | 12 => 5
  | 13 => 5
  | 14 => 5
  | 15 => 5
  | 16 => 5
  | 17 => 5
  | 18 => 3
  | 19 => 1
  | 20 => 0
  | 21 => 1
  | 22 => 0
  | 23 => 7
  | 24 => 3
  | 25 => 3
  | 26 => 3
  | 27 => 3
  | 28 => 15
  | 29 => 5
  | 30 => 5
  | 31 => 0
  | 32 => 5
  | 33 => 9
  | 34 => 5
  | 35 => 1
  | 36 => 0
  | 37 => 0
  | 38 => 1
  | 39 => 7
  | 40 => 11
  | 41 => 7
  | 42 => 3
  | 43 => 3
  | 44 => 3
  | 45 => 3
  | 46 => 1
  | 47 => 13
  | 48 => 1
  | 49 => 1
  | 50 => 9
  | 51 => 5
  | 52 => 3
  | 53 => 3
  | 54 => 0
  | 55 => 3
  | 56 => 1
  | 57 => 1
  | 58 => 1
  | 59 => 5
  | 60 => 5
  | 61 => 5
  | 62 => 5
  | 63 => 5
  | 64 => 5
  | 65 => 5
  | 66 => 5
  | 67 => 5
  | 68 => 5
  | 69 => 5
  | 70 => 5
  | 71 => 1
  | 72 => 5
  | 73 => 5
  | 74 => 1
  | 75 => 0
  | 76 => 1
  | 77 => 1
  | 78 => 4
  | 79 => 2
  | 80 => 1
  | 81 => 4
  | 82 => 0
  | 83 => 2
  | 84 => 0
  | 85 => 4
  | 86 => 2
  | 87 => 2
  | 88 => 10
  | 89 => 1
  | 90 => 14
  | 91 => 6
  | 92 => 6
  | 93 => 0
  | 94 => 1
  | 95 => 4
  | 96 => 4
  | 97 => 8
  | 98 => 12
  | 99 => 10
  | 100 => 1
  | 101 => 2
  | 102 => 2
  | 103 => 6
  | 104 => 8
  | 105 => 0
  | 106 => 6
  | 107 => 6
  | 108 => 0
  | 109 => 4
  | 110 => 8
  | 111 => 1
  | 112 => 2
  | 113 => 0
  | 114 => 0
  | 115 => 0
  | 116 => 0
  | 117 => 0
  | 118 => 0
  | 119 => 4
  | 120 => 0
  | 121 => 4
  | _ => 0

inductive NonEmptyPath (E : List (Nat × Nat)) : Nat → Nat → Nat → Prop where
  | single {u v : Nat} : (u, v) ∈ E → NonEmptyPath E u v 1
  | cons {u w v n : Nat} : (u, w) ∈ E → NonEmptyPath E w v n → NonEmptyPath E u v (n + 1)

theorem path_rank_bound (E : List (Nat × Nat)) (rank : Nat → Nat)
    (hStrict : ∀ e ∈ E, rank e.2 < rank e.1)
    {u v n : Nat} (hPath : NonEmptyPath E u v n) :
    rank v + n ≤ rank u := by
  induction hPath with
  | single hMem => exact hStrict _ hMem
  | cons hMem _ ih =>
    have hEdge := hStrict _ hMem
    dsimp only at hEdge
    omega

theorem acyclic_of_strict_rank (E : List (Nat × Nat)) (rank : Nat → Nat)
    (hStrict : ∀ e ∈ E, rank e.2 < rank e.1) :
    ∀ u n, ¬ NonEmptyPath E u u n := by
  intro u n hCycle
  have hBound := path_rank_bound E rank hStrict hCycle
  cases hCycle with
  | single _ => omega
  | cons _ _ => omega

theorem path_len_le_maxRank (E : List (Nat × Nat)) (rank : Nat → Nat) (maxR : Nat)
    (hStrict : ∀ e ∈ E, rank e.2 < rank e.1)
    (hTop : ∀ w, rank w ≤ maxR)
    {u v n : Nat} (hPath : NonEmptyPath E u v n) :
    n ≤ maxR := by
  have hBound := path_rank_bound E rank hStrict hPath
  have hU := hTop u
  omega

def weight (B r : Nat) : Nat := (B + 1) ^ r

def busPotential (B : Nat) (rank : Nat → Nat) : List Nat → Nat
  | [] => 0
  | u :: rest => weight B (rank u) + busPotential B rank rest

theorem busPotential_append (B : Nat) (rank : Nat → Nat) (xs ys : List Nat) :
    busPotential B rank (xs ++ ys) = busPotential B rank xs + busPotential B rank ys := by
  induction xs with
  | nil => simp [busPotential]
  | cons x xs ih => simp [busPotential, ih, Nat.add_assoc]

theorem busPotential_children_le (B : Nat) (rank : Nat → Nat) (r : Nat) (children : List Nat)
    (hKids : ∀ v ∈ children, rank v < r) :
    busPotential B rank children ≤ children.length * (B + 1) ^ (r - 1) := by
  induction children with
  | nil => simp [busPotential]
  | cons c cs ih =>
    have hc : rank c < r := hKids c (by simp)
    have hPow : (B + 1) ^ rank c ≤ (B + 1) ^ (r - 1) :=
      Nat.pow_le_pow_right (Nat.succ_pos B) (by omega)
    have hRest := ih (fun v hv => hKids v (by simp [hv]))
    simp only [busPotential, weight, List.length_cons]
    have hMul : (cs.length + 1) * (B + 1) ^ (r - 1) =
        (B + 1) ^ (r - 1) + cs.length * (B + 1) ^ (r - 1) := by
      rw [Nat.add_mul, Nat.one_mul, Nat.add_comm]
    omega

theorem busPotential_children_lt (B : Nat) (rank : Nat → Nat) (r : Nat) (children : List Nat)
    (hLen : children.length ≤ B)
    (hKids : ∀ v ∈ children, rank v < r) :
    busPotential B rank children < weight B r := by
  cases children with
  | nil =>
    simp [busPotential, weight]
    exact Nat.pow_pos (Nat.succ_pos B)
  | cons c cs =>
    have hc : rank c < r := hKids c (by simp)
    have hSub : r = (r - 1) + 1 := by omega
    have hLe := busPotential_children_le B rank r (c :: cs) hKids
    have hBasePos : 1 ≤ (B + 1) ^ (r - 1) := Nat.pow_pos (Nat.succ_pos B)
    have hLenLt : (c :: cs).length ≤ B := hLen
    have hProd : (c :: cs).length * (B + 1) ^ (r - 1) ≤ B * (B + 1) ^ (r - 1) :=
      Nat.mul_le_mul_right _ hLenLt
    have hStep : B * (B + 1) ^ (r - 1) < (B + 1) * (B + 1) ^ (r - 1) := by
      rw [Nat.add_mul, Nat.one_mul]
      omega
    have hWeight : (B + 1) * (B + 1) ^ (r - 1) = weight B r := by
      calc
        (B + 1) * (B + 1) ^ (r - 1) = (B + 1) ^ (r - 1) * (B + 1) := Nat.mul_comm _ _
        _ = (B + 1) ^ ((r - 1) + 1) := rfl
        _ = weight B r := by rw [← hSub]; rfl
    omega

inductive BusStep (E : List (Nat × Nat)) (B : Nat) : List Nat → List Nat → Prop where
  | pop {u : Nat} {rest children : List Nat} :
      children.length ≤ B →
      (∀ v ∈ children, (u, v) ∈ E) →
      BusStep E B (u :: rest) (rest ++ children)

theorem bus_step_potential_lt (E : List (Nat × Nat)) (B : Nat) (rank : Nat → Nat)
    (hStrict : ∀ e ∈ E, rank e.2 < rank e.1)
    {q q' : List Nat} (hStep : BusStep E B q q') :
    busPotential B rank q' < busPotential B rank q := by
  cases hStep with
  | @pop u rest children hLen hEdges =>
    rw [busPotential_append]
    simp only [busPotential]
    have hKids : ∀ v ∈ children, rank v < rank u := fun v hv => hStrict (u, v) (hEdges v hv)
    have hLt := busPotential_children_lt B rank (rank u) children hLen hKids
    omega

inductive BusDrains (E : List (Nat × Nat)) (B : Nat) : List Nat → Prop where
  | empty : BusDrains E B []
  | step {u : Nat} {rest : List Nat} :
      (∀ q', BusStep E B (u :: rest) q' → BusDrains E B q') →
      BusDrains E B (u :: rest)

theorem bus_drain_terminates (E : List (Nat × Nat)) (B : Nat) (rank : Nat → Nat)
    (hStrict : ∀ e ∈ E, rank e.2 < rank e.1) (q0 : List Nat) :
    BusDrains E B q0 := by
  have hGen : ∀ k q, busPotential B rank q = k → BusDrains E B q := by
    intro k
    induction k using Nat.strongRecOn with
    | ind k ih =>
      intro q hEq
      cases q with
      | nil => exact BusDrains.empty
      | cons u rest =>
        apply BusDrains.step
        intro q' hStep
        have hLt := bus_step_potential_lt E B rank hStrict hStep
        exact ih (busPotential B rank q') (by omega) q' rfl
  exact hGen (busPotential B rank q0) q0 rfl

theorem tcpip_edges_strict_rank :
    edges.all (fun e => decide (rankOf e.2 < rankOf e.1)) = true := by
  decide

theorem tcpip_ranks_bounded :
    (List.range nodeCount).all (fun u => decide (rankOf u ≤ maxRank)) = true := by
  decide

theorem tcpip_strict_rank_prop : ∀ e ∈ edges, rankOf e.2 < rankOf e.1 := by
  intro e hMem
  exact of_decide_eq_true (List.all_eq_true.mp tcpip_edges_strict_rank e hMem)

theorem tcpip_bus_acyclic : ∀ u n, ¬ NonEmptyPath edges u u n :=
  acyclic_of_strict_rank edges rankOf tcpip_strict_rank_prop

theorem tcpip_bus_cascade_depth_bounded :
    ∀ u v n, u < nodeCount → NonEmptyPath edges u v n → n ≤ maxRank := by
  intro u v n _ hPath
  have hBound := path_rank_bound edges rankOf tcpip_strict_rank_prop hPath
  have hNodes : rankOf u ≤ maxRank := by
    have huMem : u ∈ List.range nodeCount := List.mem_range.mpr ‹u < nodeCount›
    exact of_decide_eq_true (List.all_eq_true.mp tcpip_ranks_bounded u huMem)
  omega

theorem tcpip_fifo_bus_terminates (q0 : List Nat) :
    BusDrains edges maxFanout q0 :=
  bus_drain_terminates edges maxFanout rankOf tcpip_strict_rank_prop q0

end SystemCompositionCert

#print axioms SystemCompositionCert.tcpip_bus_acyclic
#print axioms SystemCompositionCert.tcpip_bus_cascade_depth_bounded
#print axioms SystemCompositionCert.tcpip_fifo_bus_terminates
