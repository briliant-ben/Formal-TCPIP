/- Auto-generated & machine-checked cross-module FIFO event-bus composition certificate.
   Source SHA-256: 5f6a686498da4ab5e6926e5d54f3df153f3ab8cbb5f5e4f4c58a4be9af98b1aa
-/
namespace SystemCompositionCert

set_option maxRecDepth 16384

def systemJsonSha256 : String := "5f6a686498da4ab5e6926e5d54f3df153f3ab8cbb5f5e4f4c58a4be9af98b1aa"
def nodeCount : Nat := 148
def edgeCount : Nat := 197
def maxRank : Nat := 19
def maxFanout : Nat := 3

def edges : List (Nat × Nat) := [
  (0, 86), (1, 86), (2, 86), (3, 88), (3, 89), (3, 90), (4, 90), (5, 89),
  (6, 87), (6, 90), (7, 92), (7, 94), (8, 92), (9, 92), (9, 94), (10, 93),
  (11, 91), (11, 92), (11, 94), (12, 94), (13, 94), (14, 94), (15, 94), (16, 96),
  (16, 97), (17, 96), (17, 97), (18, 97), (19, 95), (19, 97), (20, 97), (21, 100),
  (21, 102), (22, 98), (22, 102), (23, 98), (23, 99), (23, 101), (24, 98), (24, 100),
  (26, 113), (28, 105), (28, 111), (28, 112), (29, 105), (30, 105), (31, 105), (32, 105),
  (32, 113), (33, 106), (34, 103), (34, 104), (34, 105), (34, 107), (34, 108), (34, 109),
  (34, 110), (34, 111), (34, 112), (34, 113), (35, 114), (35, 115), (36, 114), (36, 115),
  (38, 115), (39, 118), (40, 116), (41, 117), (42, 127), (45, 130), (46, 123), (46, 128),
  (46, 129), (47, 120), (47, 121), (47, 128), (47, 129), (47, 130), (48, 124), (48, 127),
  (48, 130), (49, 123), (50, 123), (51, 123), (52, 123), (52, 130), (53, 130), (54, 119),
  (54, 120), (54, 121), (54, 122), (54, 125), (54, 126), (54, 128), (54, 129), (54, 130),
  (55, 127), (56, 130), (57, 133), (58, 131), (58, 133), (59, 132), (60, 134), (60, 135),
  (61, 134), (61, 135), (63, 135), (64, 136), (65, 136), (66, 136), (67, 139), (68, 138),
  (69, 137), (69, 139), (70, 141), (70, 145), (71, 145), (72, 145), (73, 145), (74, 145),
  (75, 145), (76, 145), (77, 140), (77, 141), (77, 142), (77, 143), (77, 144), (77, 145),
  (78, 145), (79, 141), (79, 145), (80, 145), (81, 141), (81, 145), (82, 141), (83, 147),
  (84, 147), (85, 146), (87, 27), (88, 27), (91, 5), (91, 27), (92, 27), (93, 11),
  (94, 32), (95, 42), (96, 43), (97, 52), (99, 24), (102, 32), (102, 52), (103, 0),
  (104, 3), (105, 1), (106, 34), (107, 40), (108, 37), (109, 54), (111, 31), (111, 76),
  (111, 77), (112, 10), (112, 23), (112, 30), (112, 68), (112, 85), (114, 25), (115, 32),
  (116, 39), (117, 29), (118, 28), (119, 47), (120, 58), (121, 62), (122, 64), (123, 65),
  (124, 20), (125, 48), (128, 51), (128, 76), (128, 77), (129, 19), (129, 23), (129, 50),
  (129, 68), (129, 85), (131, 57), (132, 49), (133, 46), (134, 44), (135, 53), (139, 32),
  (139, 52), (145, 32), (145, 52), (147, 32), (147, 52)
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
  | 10 => 7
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
  | 22 => 5
  | 23 => 3
  | 24 => 1
  | 25 => 0
  | 26 => 1
  | 27 => 0
  | 28 => 9
  | 29 => 3
  | 30 => 3
  | 31 => 3
  | 32 => 3
  | 33 => 19
  | 34 => 17
  | 35 => 5
  | 36 => 5
  | 37 => 0
  | 38 => 5
  | 39 => 11
  | 40 => 13
  | 41 => 5
  | 42 => 1
  | 43 => 0
  | 44 => 0
  | 45 => 1
  | 46 => 7
  | 47 => 13
  | 48 => 7
  | 49 => 3
  | 50 => 3
  | 51 => 3
  | 52 => 3
  | 53 => 1
  | 54 => 15
  | 55 => 1
  | 56 => 1
  | 57 => 9
  | 58 => 11
  | 59 => 5
  | 60 => 3
  | 61 => 3
  | 62 => 0
  | 63 => 3
  | 64 => 1
  | 65 => 1
  | 66 => 1
  | 67 => 5
  | 68 => 1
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
  | 79 => 5
  | 80 => 5
  | 81 => 5
  | 82 => 1
  | 83 => 5
  | 84 => 5
  | 85 => 1
  | 86 => 0
  | 87 => 1
  | 88 => 1
  | 89 => 0
  | 90 => 0
  | 91 => 2
  | 92 => 1
  | 93 => 6
  | 94 => 4
  | 95 => 2
  | 96 => 1
  | 97 => 4
  | 98 => 0
  | 99 => 2
  | 100 => 0
  | 101 => 0
  | 102 => 4
  | 103 => 2
  | 104 => 3
  | 105 => 2
  | 106 => 18
  | 107 => 14
  | 108 => 1
  | 109 => 16
  | 110 => 0
  | 111 => 6
  | 112 => 8
  | 113 => 0
  | 114 => 1
  | 115 => 4
  | 116 => 12
  | 117 => 4
  | 118 => 10
  | 119 => 14
  | 120 => 12
  | 121 => 1
  | 122 => 2
  | 123 => 2
  | 124 => 6
  | 125 => 8
  | 126 => 0
  | 127 => 0
  | 128 => 6
  | 129 => 6
  | 130 => 0
  | 131 => 10
  | 132 => 4
  | 133 => 8
  | 134 => 1
  | 135 => 2
  | 136 => 0
  | 137 => 0
  | 138 => 0
  | 139 => 4
  | 140 => 0
  | 141 => 0
  | 142 => 0
  | 143 => 0
  | 144 => 0
  | 145 => 4
  | 146 => 0
  | 147 => 4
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
