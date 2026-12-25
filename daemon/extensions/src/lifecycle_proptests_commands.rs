//! The commands `lifecycle_proptests.rs` runs, and the seeded generator that picks them.

use sw_kernel::ContextId;

#[derive(Clone, Copy)]
pub(super) struct SplitMix64(pub(super) u64);

impl SplitMix64 {
    pub(super) fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub(super) fn choose_index(&mut self, len: usize) -> usize {
        (self.next_u64() as usize) % len
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum BundleChoice {
    Alpha,
    Beta,
}

impl BundleChoice {
    pub(super) const ALL: [Self; 2] = [Self::Alpha, Self::Beta];

    pub(super) fn id(self) -> &'static str {
        match self {
            Self::Alpha => "bundle-alpha",
            Self::Beta => "bundle-beta",
        }
    }

    pub(super) fn kind(self) -> &'static str {
        match self {
            Self::Alpha => "alpha",
            Self::Beta => "beta",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum CtxChoice {
    Default,
    Personal,
    Work,
}

impl CtxChoice {
    pub(super) const ALL: [Self; 3] = [Self::Default, Self::Personal, Self::Work];

    pub(super) fn context_id(self) -> ContextId {
        match self {
            Self::Default => ContextId::default(),
            Self::Personal => "personal".parse().expect("personal"),
            Self::Work => "work".parse().expect("work"),
        }
    }
}

#[derive(Debug, Clone)]
pub(super) enum Cmd {
    Start {
        bundle: BundleChoice,
        ctx: CtxChoice,
        gen_idx: usize,
    },
    StopInContext {
        bundle: BundleChoice,
        ctx: CtxChoice,
    },
    ReleaseStartInContext {
        bundle: BundleChoice,
        ctx: CtxChoice,
        target_ctx: CtxChoice,
    },
    BeginUpgrade {
        bundle: BundleChoice,
    },
    EndUpgrade {
        bundle: BundleChoice,
    },
    CheckUpgrade {
        bundle: BundleChoice,
        target_ctx: CtxChoice,
    },
    ReloadSnapshotFromDisk,
    /// Another Generation becomes the bundle's `.current`, as a cold start after an install does.
    SetCurrent {
        bundle: BundleChoice,
        gen_idx: usize,
    },
    /// What a daemon that starts now would restore. `None` is a missing or broken `.current`.
    CheckNextStart {
        current: [Option<usize>; 2],
    },
}

fn gen_bundle(rng: &mut SplitMix64) -> BundleChoice {
    BundleChoice::ALL[rng.choose_index(BundleChoice::ALL.len())]
}

fn gen_ctx(rng: &mut SplitMix64) -> CtxChoice {
    CtxChoice::ALL[rng.choose_index(CtxChoice::ALL.len())]
}

fn gen_cmd(rng: &mut SplitMix64) -> Cmd {
    match rng.choose_index(9) {
        0 => Cmd::Start {
            bundle: gen_bundle(rng),
            ctx: gen_ctx(rng),
            gen_idx: rng.choose_index(2),
        },
        1 => Cmd::StopInContext {
            bundle: gen_bundle(rng),
            ctx: gen_ctx(rng),
        },
        2 => Cmd::ReleaseStartInContext {
            bundle: gen_bundle(rng),
            ctx: gen_ctx(rng),
            target_ctx: gen_ctx(rng),
        },
        3 => Cmd::BeginUpgrade {
            bundle: gen_bundle(rng),
        },
        4 => Cmd::EndUpgrade {
            bundle: gen_bundle(rng),
        },
        5 => Cmd::CheckUpgrade {
            bundle: gen_bundle(rng),
            target_ctx: gen_ctx(rng),
        },
        6 => Cmd::SetCurrent {
            bundle: gen_bundle(rng),
            gen_idx: rng.choose_index(2),
        },
        7 => Cmd::CheckNextStart {
            current: [(); 2].map(|()| [None, Some(0), Some(1)][rng.choose_index(3)]),
        },
        _ => Cmd::ReloadSnapshotFromDisk,
    }
}

pub(super) fn gen_cmds(rng: &mut SplitMix64) -> Vec<Cmd> {
    let len = 1 + rng.choose_index(40);
    (0..len).map(|_| gen_cmd(rng)).collect()
}
