/- Auto-generated & machine-checked cross-module FIFO event-bus composition certificate.
   Source SHA-256: 34f7e4e28e549fb60fab67f8be58c5264cd8c22876214b71b9948b961838798a
-/
namespace SystemCompositionCert

set_option maxRecDepth 16384

def systemJsonSha256 : String := "34f7e4e28e549fb60fab67f8be58c5264cd8c22876214b71b9948b961838798a"
def nodeCount : Nat := 141
def edgeCount : Nat := 188
def maxRank : Nat := 17
def maxFanout : Nat := 3

def edges : List (Nat × Nat) := [
  (0, 83), (1, 83), (2, 83), (3, 85), (3, 86), (3, 87), (4, 87), (5, 86),
  (6, 84), (6, 87), (7, 89), (7, 90), (8, 89), (9, 89), (9, 90), (10, 88),
  (10, 89), (10, 90), (11, 90), (12, 90), (13, 90), (14, 90), (15, 92), (15, 93),
  (16, 92), (16, 93), (17, 93), (18, 91), (18, 93), (19, 93), (20, 96), (20, 97),
  (21, 94), (21, 97), (22, 94), (22, 95), (23, 94), (23, 96), (25, 108), (27, 100),
  (27, 106), (27, 107), (28, 100), (29, 100), (30, 100), (31, 100), (31, 108), (32, 101),
  (33, 98), (33, 99), (33, 100), (33, 102), (33, 103), (33, 104), (33, 105), (33, 106),
  (33, 107), (33, 108), (34, 109), (34, 110), (35, 109), (35, 110), (37, 110), (38, 112),
  (39, 111), (40, 121), (43, 124), (44, 117), (44, 122), (44, 123), (45, 114), (45, 115),
  (45, 122), (45, 123), (45, 124), (46, 118), (46, 121), (46, 124), (47, 117), (48, 117),
  (49, 117), (50, 117), (51, 124), (52, 113), (52, 114), (52, 115), (52, 116), (52, 119),
  (52, 120), (52, 122), (52, 123), (52, 124), (53, 121), (54, 124), (55, 126), (56, 125),
  (57, 127), (57, 128), (58, 127), (58, 128), (60, 128), (61, 129), (62, 129), (63, 129),
  (64, 132), (65, 131), (66, 130), (66, 132), (67, 134), (67, 138), (68, 138), (69, 138),
  (70, 138), (71, 138), (72, 138), (73, 138), (74, 133), (74, 134), (74, 135), (74, 136),
  (74, 137), (74, 138), (75, 138), (76, 134), (76, 138), (77, 138), (78, 134), (78, 138),
  (79, 134), (80, 140), (81, 140), (82, 139), (84, 26), (85, 26), (88, 5), (88, 26),
  (89, 26), (90, 31), (91, 40), (92, 41), (93, 50), (95, 23), (97, 31), (97, 50),
  (98, 0), (99, 3), (100, 1), (101, 33), (102, 38), (103, 36), (104, 52), (106, 30),
  (106, 73), (106, 74), (107, 10), (107, 22), (107, 29), (107, 65), (107, 82), (109, 24),
  (110, 31), (111, 28), (112, 27), (113, 45), (114, 55), (115, 59), (116, 61), (117, 62),
  (118, 19), (119, 46), (122, 49), (122, 73), (122, 74), (123, 18), (123, 22), (123, 48),
  (123, 65), (123, 82), (125, 47), (126, 44), (127, 42), (128, 51), (132, 31), (132, 50),
  (138, 31), (138, 50), (140, 31), (140, 50)
]

def rankOf : Nat → Nat
  | 0 => 1
  | 1 => 1
  | 2 => 1
  | 3 => 2
  | 4 => 1
  | 5 => 1
  | 6 => 2
  | 7 => 5
  | 8 => 2
  | 9 => 5
  | 10 => 5
  | 11 => 5
  | 12 => 5
  | 13 => 5
  | 14 => 5
  | 15 => 5
  | 16 => 5
  | 17 => 5
  | 18 => 5
  | 19 => 5
  | 20 => 5
  | 21 => 5
  | 22 => 3
  | 23 => 1
  | 24 => 0
  | 25 => 1
  | 26 => 0
  | 27 => 7
  | 28 => 3
  | 29 => 3
  | 30 => 3
  | 31 => 3
  | 32 => 17
  | 33 => 15
  | 34 => 5
  | 35 => 5
  | 36 => 0
  | 37 => 5
  | 38 => 9
  | 39 => 5
  | 40 => 1
  | 41 => 0
  | 42 => 0
  | 43 => 1
  | 44 => 7
  | 45 => 11
  | 46 => 7
  | 47 => 3
  | 48 => 3
  | 49 => 3
  | 50 => 3
  | 51 => 1
  | 52 => 13
  | 53 => 1
  | 54 => 1
  | 55 => 9
  | 56 => 5
  | 57 => 3
  | 58 => 3
  | 59 => 0
  | 60 => 3
  | 61 => 1
  | 62 => 1
  | 63 => 1
  | 64 => 5
  | 65 => 1
  | 66 => 5
  | 67 => 5
  | 68 => 5
  | 69 => 5
  | 70 => 5
  | 71 => 5
  | 72 => 5
  | 73 => 5
  | 74 => 5
  | 75 => 5
  | 76 => 5
  | 77 => 5
  | 78 => 5
  | 79 => 1
  | 80 => 5
  | 81 => 5
  | 82 => 1
  | 83 => 0
  | 84 => 1
  | 85 => 1
  | 86 => 0
  | 87 => 0
  | 88 => 2
  | 89 => 1
  | 90 => 4
  | 91 => 2
  | 92 => 1
  | 93 => 4
  | 94 => 0
  | 95 => 2
  | 96 => 0
  | 97 => 4
  | 98 => 2
  | 99 => 3
  | 100 => 2
  | 101 => 16
  | 102 => 10
  | 103 => 1
  | 104 => 14
  | 105 => 0
  | 106 => 6
  | 107 => 6
  | 108 => 0
  | 109 => 1
  | 110 => 4
  | 111 => 4
  | 112 => 8
  | 113 => 12
  | 114 => 10
  | 115 => 1
  | 116 => 2
  | 117 => 2
  | 118 => 6
  | 119 => 8
  | 120 => 0
  | 121 => 0
  | 122 => 6
  | 123 => 6
  | 124 => 0
  | 125 => 4
  | 126 => 8
  | 127 => 1
  | 128 => 2
  | 129 => 0
  | 130 => 0
  | 131 => 0
  | 132 => 4
  | 133 => 0
  | 134 => 0
  | 135 => 0
  | 136 => 0
  | 137 => 0
  | 138 => 4
  | 139 => 0
  | 140 => 4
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
  decide +kernel

theorem tcpip_ranks_bounded :
    (List.range nodeCount).all (fun u => decide (rankOf u ≤ maxRank)) = true := by
  decide +kernel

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
