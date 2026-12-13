//! Multi-frame Kawauso beanie-otter ASCII art frames for the live node Tamagotchi TUI.

use crate::telemetry::PetMood;

/// 6-line ASCII animation frame (width 38 chars) depicting the Kawauso beanie-otter mascot.
#[derive(Debug, Clone, Copy)]
pub struct PetFrame {
    pub lines: [&'static str; 6],
    pub status: &'static str,
    pub accent_ansi: &'static str,
}

const LIME: &str = "\x1b[38;5;154m";
const SKY: &str = "\x1b[38;5;117m";
const GOLD: &str = "\x1b[38;5;221m";
const VIOLET: &str = "\x1b[38;5;141m";
const CORAL: &str = "\x1b[38;5;203m";

const FRAMES: [[[&str; 6]; 2]; 6] = [
    [[
        "          .---===---.        .        ",
        "        /#############\\      z        ",
        "       |===============|              ",
        "       (      (o)      )   ~          ",
        "     ~  \\= (___) =/   ~  ~   ~        ",
        "    ~~~  ~\\_____/~  ~~~~~  ~~~        ",
    ], [
        "          .---===---.         Z       ",
        "        /#############\\     .         ",
        "       |===============|              ",
        "       (      (o)      )      ~       ",
        "    ~   \\= (___) =/  ~    ~     ~     ",
        "   ~~~~  ~\\_____/~  ~~~~~~  ~~~~      ",
    ]],
    [[
        "     *    .---===---.    >>           ",
        "        /#############\\    >>>        ",
        "   >>  |===============|              ",
        "       (      (o)      )  >>          ",
        "  ~~~   \\= (___) =/  ~~~~~            ",
        "  >>>>>  ~\\_____/~  >>>>>>            ",
    ], [
        "      >>  .---===---.     *           ",
        "   >>>  /#############\\               ",
        "       |===============|   >>>        ",
        "    >> (      (o)      )              ",
        "   ~~~~~ \\= (___) =/  ~~~             ",
        "   >>>>>> ~\\_____/~  >>>>>            ",
    ]],
    [[
        "    (X)   .---===---.   <3   (X)      ",
        "        /#############\\               ",
        "   *   |===============|   *          ",
        "       (      (o)      )              ",
        "    +   \\= (^_^) =/   +               ",
        "    ~~~  ~\\_____/~  ~~~~~             ",
    ], [
        "   <3  *  .---===---.  (X)    *       ",
        "    (X) /#############\\   <3          ",
        "       |===============|              ",
        "    +  (      (o)      )  +           ",
        "        \\= (^v^) =/                   ",
        "   ~~~~~ ~\\_____/~  ~~~~              ",
    ]],
    [[
        "   ((     .---===---.     ))          ",
        "  ((    /#############\\    ))         ",
        "       |===============|              ",
        "   ((  (      (o)      )  ))          ",
        "        \\= (___) =/                   ",
        "    ~~~  ~\\_____/~  ~~~~~             ",
    ], [
        "  (((     .---===---.     )))         ",
        " (((    /#############\\    )))        ",
        "  ((   |===============|   ))         ",
        "       (      (o)      )              ",
        "        \\= (___) =/                   ",
        "   ~~~~~ ~\\_____/~  ~~~~              ",
    ]],
    [[
        "          .---===---.    [OK]         ",
        "        /#############\\               ",
        "  [PQ] |===============|              ",
        "       (      (o)      )  [OK]        ",
        "        \\= (___) =/                   ",
        "    ~~~  ~\\_____/~  ~~~~~             ",
    ], [
        "   [OK]   .---===---.                 ",
        "        /#############\\  [PQ]         ",
        "       |===============|              ",
        "       (      (o)      )  [OK]        ",
        "        \\= (___) =/                   ",
        "   ~~~~~ ~\\_____/~  ~~~~              ",
    ]],
    [[
        "     !    .---===---.    !            ",
        "        /#############\\               ",
        "       |===============|              ",
        "       (     (o)       )              ",
        "        \\= ( - ) =/                   ",
        "    ~~~  ~\\_____/~  ~~~~~             ",
    ], [
        "          .---===---.      !          ",
        "    !   /#############\\               ",
        "       |===============|              ",
        "       (       (o)     )              ",
        "        \\= ( - ) =/                   ",
        "   ~~~~~ ~\\_____/~  ~~~~              ",
    ]],
];

const STATUSES: [(&str, &str); 6] = [
    ("Floating on Tor · waiting for blind jobs", SKY),
    ("Paddling fast · routing blind job on Tor", LIME),
    ("Ka-ching! Earned XMR payout credit!", GOLD),
    ("Gossip sync with community node swarm", VIOLET),
    ("Served post-quantum binary attestation", LIME),
    ("Blocked invalid or rate-limited request", CORAL),
];

/// Return the animated beanie-otter frame, status message, and accent color for `(mood, tick)`.
#[must_use]
pub const fn frame_for(mood: PetMood, tick: u64) -> PetFrame {
    let idx = mood as usize;
    let (status, accent_ansi) = STATUSES[idx];
    PetFrame {
        lines: FRAMES[idx][(tick & 1) as usize],
        status,
        accent_ansi,
    }
}
