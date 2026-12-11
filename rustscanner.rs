// ============================================================================
//  RUSTSCANNER v3.0 — single-file, self-installing OSINT username scanner
//  + zero-config file transfer.
//
//  Build & install (one time):   rustc rustscanner.rs && .\rustscanner.exe
//  Afterwards, from any new terminal:
//      rustscanner <username>        rustscanner --help        rustscanner uninstall
//
//  This file is a bootstrapper: it embeds the full Cargo project below, builds it
//  with LTO, installs the binary, and adds it to your PATH. Re-running it only
//  rebuilds when the embedded source has changed.
// ============================================================================
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const MAIN_RS: &str = r#####"use bytes::Bytes;
use clap::{ArgAction, Args, Parser, Subcommand};
use colored::*;
use futures::stream::{self, StreamExt};
use indicatif::{ProgressBar, ProgressStyle};
use regex::Regex;
use reqwest::{redirect::Policy, Client};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    fs::File as TokioFile,
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_util::io::ReaderStream;

const VERSION: &str = "3.0.0";

macro_rules! re {
    ($p:expr) => {{
        static R: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        R.get_or_init(|| Regex::new($p).unwrap())
    }};
}

// ============================================================================
// CLI
// ============================================================================

#[derive(Args, Clone)]
struct ScanArgs {
    /// One or more usernames to enumerate
    #[arg(value_name = "USERNAME")]
    usernames: Vec<String>,

    /// Include adult / NSFW platforms (use --nsfw false to skip them)
    #[arg(long, default_value_t = true, action = ArgAction::Set)]
    nsfw: bool,

    /// Also list rejected sites (not found / blocked / unverifiable) with the reason
    #[arg(short, long, default_value_t = false)]
    all: bool,

    /// Simultaneous HTTP workers
    #[arg(short, long, default_value_t = 30)]
    concurrency: usize,

    /// Per-request timeout in seconds
    #[arg(short, long, default_value_t = 12)]
    timeout: u64,

    /// Retries on timeouts / 429 / 5xx
    #[arg(long, default_value_t = 2)]
    retries: u32,

    /// Save results (verified only, or everything with --all) to a JSON file
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Only scan these sites (comma separated names, e.g. github,reddit,tiktok)
    #[arg(long)]
    sites: Option<String>,

    /// Only scan this category (Developer, Social, Gaming, Video, Music, Creative, Writing, Adult/NSFW ...)
    #[arg(long)]
    category: Option<String>,

    /// Route traffic through a proxy (http://, https:// or socks5://)
    #[arg(long)]
    proxy: Option<String>,

    /// Load extra sites from a JSON file (see README: "Adding your own sites")
    #[arg(long)]
    custom: Option<PathBuf>,

    /// Print the built-in site database and exit
    #[arg(long, default_value_t = false)]
    list_sites: bool,
}

#[derive(Parser)]
#[command(
    name = "rustscanner",
    version = VERSION,
    about = "RustScanner — verified OSINT username scanner with profile previews + fast file transfer",
    args_conflicts_with_subcommands = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    #[command(flatten)]
    scan: ScanArgs,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan usernames (same as `rustscanner <username>`)
    Scan(ScanArgs),
    /// Upload a file to the internet relay and print a receive command
    Send { file: PathBuf },
    /// Download a file from a transfer URL
    Receive {
        url: String,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Host a direct TCP file stream (LAN / VPN / port-forwarded)
    Host {
        file: PathBuf,
        #[arg(short, long, default_value_t = 9876)]
        port: u16,
    },
    /// Pull a file from a RustScanner TCP host
    Connect {
        addr: String,
        #[arg(short, long, default_value = ".")]
        out_dir: PathBuf,
    },
    /// Completely remove RustScanner (binary, source, build cache and PATH entry)
    Uninstall {
        /// Skip the confirmation prompt
        #[arg(short, long, default_value_t = false)]
        yes: bool,
    },
}

// ============================================================================
// DATA MODEL
// ============================================================================

#[derive(Clone, Copy)]
enum Det {
    /// 2xx = exists
    Status,
    /// 2xx and none of these error strings in body = exists
    Message(&'static [&'static str]),
    /// 2xx and body contains this marker ({} = username) = exists
    BodyHas(&'static str),
    /// 2xx and final URL contains this = exists
    FinalUrl(&'static str),
    /// 2xx, JSON body, and this JSON pointer is present & non-empty = exists
    JsonHas(&'static str),
    /// 2xx and body is a bare number
    Numeric,
}

#[derive(Clone, Copy)]
struct JMap {
    name: &'static str,
    bio: &'static str,
    loc: &'static str,
    joined: &'static str,
    followers: &'static str,
    following: &'static str,
    posts: &'static str,
    posts_label: &'static str,
    avatar: &'static str,
    extra: &'static [(&'static str, &'static str)],
    dead: &'static [(&'static str, &'static str)],
}

const J0: JMap = JMap {
    name: "",
    bio: "",
    loc: "",
    joined: "",
    followers: "",
    following: "",
    posts: "",
    posts_label: "Posts",
    avatar: "",
    extra: &[],
    dead: &[],
};

#[derive(Clone, Copy)]
enum Ex {
    Html,
    Keys,
    Body,
    Telegram,
    Decapi,
    Json(&'static JMap),
}

#[derive(Clone)]
struct Site {
    name: &'static str,
    cat: &'static str,
    nsfw: bool,
    url: &'static str,
    api: Option<&'static str>,
    det: Det,
    ex: Ex,
    hdrs: &'static [(&'static str, &'static str)],
    handle: bool,
}

fn s(name: &'static str, cat: &'static str, url: &'static str) -> Site {
    Site {
        name,
        cat,
        nsfw: false,
        url,
        api: None,
        det: Det::Status,
        ex: Ex::Html,
        hdrs: &[],
        handle: true,
    }
}

impl Site {
    fn api(mut self, u: &'static str) -> Self {
        self.api = Some(u);
        self
    }
    fn det(mut self, d: Det) -> Self {
        self.det = d;
        self
    }
    fn ex(mut self, e: Ex) -> Self {
        self.ex = e;
        self
    }
    fn nsfw(mut self) -> Self {
        self.nsfw = true;
        self.cat = "Adult/NSFW";
        self.hdrs = AGE;
        self
    }
    fn hdr(mut self, h: &'static [(&'static str, &'static str)]) -> Self {
        self.hdrs = h;
        self
    }
    fn nohandle(mut self) -> Self {
        self.handle = false;
        self
    }
}

const AGE: &[(&str, &str)] = &[(
    "Cookie",
    "accessAgeDisclaimerPH=1; accessAgeDisclaimerUK=1; age_verified=1; ageVerified=1; over18=1; agreed=true; age_gate=1",
)];
const YT: &[(&str, &str)] = &[("Cookie", "CONSENT=YES+1; SOCS=CAI")];
const IG: &[(&str, &str)] = &[
    ("x-ig-app-id", "936619743392459"),
    ("Accept", "*/*"),
];

#[derive(Default, Serialize, Clone, Debug)]
struct Profile {
    name: Option<String>,
    bio: Option<String>,
    location: Option<String>,
    joined: Option<String>,
    followers: Option<String>,
    following: Option<String>,
    posts: Option<String>,
    posts_label: String,
    avatar: Option<String>,
    extra: BTreeMap<String, String>,
}

#[derive(Serialize, Clone, Copy, PartialEq, Debug)]
enum St {
    #[serde(rename = "VERIFIED")]
    Verified,
    #[serde(rename = "NOT FOUND")]
    NotFound,
    #[serde(rename = "INACTIVE")]
    Inactive,
    #[serde(rename = "BLOCKED")]
    Blocked,
    #[serde(rename = "UNVERIFIABLE")]
    Unverifiable,
    #[serde(rename = "ERROR")]
    Error,
}

impl St {
    fn label(&self) -> &'static str {
        match self {
            St::Verified => "VERIFIED",
            St::NotFound => "NOT FOUND",
            St::Inactive => "DEAD/INACTIVE",
            St::Blocked => "BLOCKED",
            St::Unverifiable => "UNVERIFIABLE",
            St::Error => "ERROR",
        }
    }
}

#[derive(Serialize, Clone, Debug)]
struct ScanResult {
    username: String,
    site: String,
    category: String,
    is_nsfw: bool,
    url: String,
    status: St,
    reason: String,
    http_status: u16,
    latency_ms: u128,
    profile: Option<Profile>,
}

#[derive(Serialize, Deserialize, Debug)]
struct TransferHeader {
    filename: String,
    size: u64,
    sha256: String,
}

// ============================================================================
// SITE DATABASE
// ============================================================================

const GITHUB: JMap = JMap {
    name: "/name", bio: "/bio", loc: "/location", joined: "/created_at",
    followers: "/followers", following: "/following", posts: "/public_repos", posts_label: "Repos",
    avatar: "/avatar_url",
    extra: &[("Works at", "/company"), ("Website", "/blog"), ("Gists", "/public_gists"), ("Hireable", "/hireable")],
    ..J0
};
const REDDIT: JMap = JMap {
    name: "/data/subreddit/title", bio: "/data/subreddit/public_description", joined: "/data/created_utc",
    followers: "/data/subreddit/subscribers", avatar: "/data/icon_img",
    extra: &[("Total karma", "/data/total_karma"), ("Post karma", "/data/link_karma"), ("Comment karma", "/data/comment_karma"), ("Verified", "/data/verified")],
    dead: &[("/data/is_suspended", "true")],
    ..J0
};
const HN: JMap = JMap { bio: "/about", joined: "/created", extra: &[("Karma", "/karma")], ..J0 };
const CHESS: JMap = JMap {
    name: "/name", loc: "/location", joined: "/joined", followers: "/followers", avatar: "/avatar",
    extra: &[("Title", "/title"), ("League", "/league"), ("Status", "/status"), ("Streamer", "/is_streamer")],
    dead: &[("/status", "closed")],
    ..J0
};
const LICHESS: JMap = JMap {
    name: "/username", bio: "/profile/bio", loc: "/profile/location", joined: "/createdAt",
    followers: "/nbFollowers", following: "/nbFollowing", posts: "/count/all", posts_label: "Games",
    extra: &[("Title", "/title"), ("Country", "/profile/country"), ("Patron", "/patron")],
    dead: &[("/closed", "true"), ("/disabled", "true"), ("/tosViolation", "true")],
    ..J0
};
const DEVTO: JMap = JMap {
    name: "/name", bio: "/summary", loc: "/location", joined: "/joined_at", avatar: "/profile_image",
    extra: &[("Website", "/website_url"), ("GitHub", "/github_username"), ("Twitter", "/twitter_username")],
    ..J0
};
const GITLAB: JMap = JMap {
    name: "/0/name", avatar: "/0/avatar_url",
    extra: &[("Profile", "/0/web_url"), ("State", "/0/state")],
    dead: &[("/0/state", "blocked"), ("/0/state", "banned"), ("/0/state", "deactivated"), ("/0/state", "ldap_blocked")],
    ..J0
};
const CODEBERG: JMap = JMap {
    name: "/full_name", bio: "/description", loc: "/location", joined: "/created",
    followers: "/followers_count", following: "/following_count", avatar: "/avatar_url",
    extra: &[("Website", "/website"), ("Stars given", "/starred_repos_count")],
    dead: &[("/prohibit_login", "true"), ("/active", "false")],
    ..J0
};
const KEYBASE: JMap = JMap {
    name: "/them/0/profile/full_name", bio: "/them/0/profile/bio", loc: "/them/0/profile/location",
    joined: "/them/0/basics/ctime", ..J0
};
const DOCKER: JMap = JMap {
    name: "/full_name", loc: "/location", joined: "/date_joined",
    extra: &[("Works at", "/company"), ("Type", "/type")], ..J0
};
const BLUESKY: JMap = JMap {
    name: "/displayName", bio: "/description", joined: "/createdAt", followers: "/followersCount",
    following: "/followsCount", posts: "/postsCount", avatar: "/avatar", ..J0
};
const MASTO: JMap = JMap {
    name: "/display_name", bio: "/note", joined: "/created_at", followers: "/followers_count",
    following: "/following_count", posts: "/statuses_count", avatar: "/avatar",
    extra: &[("Bot", "/bot"), ("Last post", "/last_status_at")],
    dead: &[("/suspended", "true")],
    ..J0
};
const INSTA: JMap = JMap {
    name: "/data/user/full_name", bio: "/data/user/biography",
    followers: "/data/user/edge_followed_by/count", following: "/data/user/edge_follow/count",
    posts: "/data/user/edge_owner_to_timeline_media/count", avatar: "/data/user/profile_pic_url_hd",
    extra: &[("Category/Work", "/data/user/category_name"), ("Private", "/data/user/is_private"), ("Verified", "/data/user/is_verified"), ("Website", "/data/user/external_url")],
    ..J0
};
const WIKI: JMap = JMap {
    joined: "/query/users/0/registration", posts: "/query/users/0/editcount", posts_label: "Edits",
    extra: &[("Gender", "/query/users/0/gender")], ..J0
};
const CF: JMap = JMap {
    name: "/result/0/handle", loc: "/result/0/city", joined: "/result/0/registrationTimeSeconds",
    followers: "/result/0/friendOfCount", avatar: "/result/0/titlePhoto",
    extra: &[("Rating", "/result/0/rating"), ("Rank", "/result/0/rank"), ("Max rating", "/result/0/maxRating"), ("Works at", "/result/0/organization"), ("Country", "/result/0/country")],
    ..J0
};
const GRAVATAR: JMap = JMap {
    name: "/entry/0/displayName", bio: "/entry/0/aboutMe", loc: "/entry/0/currentLocation",
    avatar: "/entry/0/thumbnailUrl", extra: &[("Profile", "/entry/0/profileUrl")], ..J0
};
const NPM: JMap = JMap { posts: "/total", posts_label: "Packages", ..J0 };
const JIKAN: JMap = JMap {
    loc: "/data/location", joined: "/data/joined", avatar: "/data/images/jpg/image_url",
    extra: &[("Last online", "/data/last_online"), ("Gender", "/data/gender")], ..J0
};
const WATTPAD: JMap = JMap {
    name: "/name", bio: "/description", loc: "/location", joined: "/createDate",
    followers: "/numFollowers", following: "/numFollowing", posts: "/numStoriesPublished", posts_label: "Stories",
    avatar: "/avatar", ..J0
};
const MIXCLOUD: JMap = JMap {
    name: "/name", bio: "/biog", loc: "/city", joined: "/created_time", followers: "/follower_count",
    following: "/following_count", posts: "/cloudcast_count", posts_label: "Uploads", avatar: "/pictures/large", ..J0
};
const DAILYMOTION: JMap = JMap {
    name: "/screenname", bio: "/description", loc: "/city", joined: "/created_time", followers: "/followers_total",
    following: "/following_total", posts: "/videos_total", posts_label: "Videos", avatar: "/avatar_360_url", ..J0
};
const SPEEDRUN: JMap = JMap {
    name: "/data/names/international", loc: "/data/location/country/names/international", joined: "/data/signup",
    extra: &[("Role", "/data/role")], ..J0
};
const ARTSTATION: JMap = JMap {
    name: "/full_name", bio: "/headline", loc: "/location", followers: "/followers_count", following: "/following_count",
    posts: "/projects_count", posts_label: "Projects", avatar: "/large_avatar_url",
    extra: &[("Likes", "/likes_count"), ("Pro member", "/pro_member")], ..J0
};
const MINECRAFT: JMap = JMap { name: "/name", extra: &[("UUID", "/id")], ..J0 };
const DUOLINGO: JMap = JMap {
    name: "/users/0/name", bio: "/users/0/bio", joined: "/users/0/creationDate", avatar: "/users/0/picture",
    extra: &[("Streak (days)", "/users/0/streak"), ("Total XP", "/users/0/totalXp")], ..J0
};
const SCRATCH: JMap = JMap {
    bio: "/profile/bio", loc: "/profile/country", joined: "/history/joined",
    extra: &[("Status", "/profile/status")], ..J0
};
const CODEWARS: JMap = JMap {
    name: "/name", extra: &[("Honor", "/honor"), ("Clan", "/clan"), ("Rank", "/ranks/overall/name"), ("Kata completed", "/codeChallenges/totalCompleted"), ("Leaderboard", "/leaderboardPosition")], ..J0
};
const FANSLY: JMap = JMap {
    name: "/response/0/displayName", bio: "/response/0/about", loc: "/response/0/location", joined: "/response/0/createdAt",
    followers: "/response/0/followCount", posts: "/response/0/timelineStats/imageCount", posts_label: "Images",
    extra: &[("Videos", "/response/0/timelineStats/videoCount"), ("Subscribers", "/response/0/subscriberCount")], ..J0
};
const KICK: JMap = JMap {
    name: "/user/username", bio: "/user/bio", followers: "/followers_count", avatar: "/user/profile_pic",
    extra: &[("Verified", "/verified")], ..J0
};

fn builtin_sites() -> Vec<Site> {
    vec![
        // ---------------- Developer & Tech ----------------
        s("GitHub", "Developer", "https://github.com/{}").api("https://api.github.com/users/{}").ex(Ex::Json(&GITHUB)),
        s("GitLab", "Developer", "https://gitlab.com/{}").api("https://gitlab.com/api/v4/users?username={}").det(Det::JsonHas("/0")).ex(Ex::Json(&GITLAB)),
        s("Codeberg", "Developer", "https://codeberg.org/{}").api("https://codeberg.org/api/v1/users/{}").ex(Ex::Json(&CODEBERG)),
        s("Bitbucket", "Developer", "https://bitbucket.org/{}/"),
        s("DEV Community", "Developer", "https://dev.to/{}").api("https://dev.to/api/users/by_username?url={}").ex(Ex::Json(&DEVTO)),
        s("HackerNews", "Developer", "https://news.ycombinator.com/user?id={}").api("https://hacker-news.firebaseio.com/v0/user/{}.json").det(Det::JsonHas("")).ex(Ex::Json(&HN)),
        s("npm", "Developer", "https://www.npmjs.com/~{}").api("https://registry.npmjs.org/-/v1/search?text=maintainer:{}&size=1").det(Det::JsonHas("/objects/0")).ex(Ex::Json(&NPM)),
        s("PyPI", "Developer", "https://pypi.org/user/{}/"),
        s("DockerHub", "Developer", "https://hub.docker.com/u/{}").api("https://hub.docker.com/v2/users/{}/").ex(Ex::Json(&DOCKER)),
        s("Replit", "Developer", "https://replit.com/@{}"),
        s("Kaggle", "Developer", "https://www.kaggle.com/{}"),
        s("CodePen", "Developer", "https://codepen.io/{}"),
        s("HackerRank", "Developer", "https://www.hackerrank.com/profile/{}"),
        s("Codeforces", "Developer", "https://codeforces.com/profile/{}").api("https://codeforces.com/api/user.info?handles={}").det(Det::JsonHas("/result/0/handle")).ex(Ex::Json(&CF)),
        s("Codewars", "Developer", "https://www.codewars.com/users/{}").api("https://www.codewars.com/api/v1/users/{}").det(Det::JsonHas("/username")).ex(Ex::Json(&CODEWARS)),
        s("Keybase", "Developer", "https://keybase.io/{}").api("https://keybase.io/_/api/1.0/user/lookup.json?usernames={}&fields=basics,profile").det(Det::JsonHas("/them/0")).ex(Ex::Json(&KEYBASE)),
        s("Gravatar", "Developer", "https://gravatar.com/{}").api("https://en.gravatar.com/{}.json").det(Det::JsonHas("/entry/0")).ex(Ex::Json(&GRAVATAR)),
        s("SourceForge", "Developer", "https://sourceforge.net/u/{}/profile"),
        s("Launchpad", "Developer", "https://launchpad.net/~{}"),
        s("Hackaday", "Developer", "https://hackaday.io/{}"),
        s("Glitch", "Developer", "https://glitch.com/@{}"),
        s("Observable", "Developer", "https://observablehq.com/@{}"),
        s("Pastebin", "Developer", "https://pastebin.com/u/{}"),
        s("Scratch", "Developer", "https://scratch.mit.edu/users/{}/").api("https://api.scratch.mit.edu/users/{}").det(Det::JsonHas("/id")).ex(Ex::Json(&SCRATCH)),
        s("Wikipedia", "Developer", "https://en.wikipedia.org/wiki/User:{}").api("https://en.wikipedia.org/w/api.php?action=query&list=users&ususers={}&usprop=editcount%7Cregistration%7Cgender&format=json").det(Det::JsonHas("/query/users/0/userid")).ex(Ex::Json(&WIKI)),
        s("Duolingo", "Developer", "https://www.duolingo.com/profile/{}").api("https://www.duolingo.com/2017-06-30/users?username={}").det(Det::JsonHas("/users/0")).ex(Ex::Json(&DUOLINGO)),
        // ---------------- Social & Messaging ----------------
        s("Reddit", "Social", "https://www.reddit.com/user/{}").api("https://www.reddit.com/user/{}/about.json").det(Det::JsonHas("/data/name")).ex(Ex::Json(&REDDIT)),
        s("Instagram", "Social", "https://www.instagram.com/{}/").api("https://i.instagram.com/api/v1/users/web_profile_info/?username={}").det(Det::JsonHas("/data/user")).ex(Ex::Json(&INSTA)).hdr(IG),
        s("TikTok", "Social", "https://www.tiktok.com/@{}").det(Det::BodyHas("\"uniqueid\":\"{}\"")).ex(Ex::Keys),
        s("Pinterest", "Social", "https://www.pinterest.com/{}/").ex(Ex::Keys),
        s("Tumblr", "Social", "https://{}.tumblr.com/"),
        s("Snapchat", "Social", "https://www.snapchat.com/add/{}"),
        s("Bluesky", "Social", "https://bsky.app/profile/{}.bsky.social").api("https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={}.bsky.social").det(Det::JsonHas("/did")).ex(Ex::Json(&BLUESKY)),
        s("Mastodon (mastodon.social)", "Social", "https://mastodon.social/@{}").api("https://mastodon.social/api/v1/accounts/lookup?acct={}").det(Det::JsonHas("/id")).ex(Ex::Json(&MASTO)),
        s("Mastodon (mastodon.online)", "Social", "https://mastodon.online/@{}").api("https://mastodon.online/api/v1/accounts/lookup?acct={}").det(Det::JsonHas("/id")).ex(Ex::Json(&MASTO)),
        s("Telegram", "Social", "https://t.me/{}").det(Det::BodyHas("tgme_page_title")).ex(Ex::Telegram),
        s("Linktree", "Social", "https://linktr.ee/{}"),
        s("Flickr", "Social", "https://www.flickr.com/people/{}/"),
        s("Disqus", "Social", "https://disqus.com/by/{}/"),
        s("Ask.fm", "Social", "https://ask.fm/{}"),
        s("Gab", "Social", "https://gab.com/{}"),
        s("About.me", "Social", "https://about.me/{}"),
        s("Imgur", "Social", "https://imgur.com/user/{}"),
        s("Cash App", "Social", "https://cash.app/${}"),
        // ---------------- Writing & Blogging ----------------
        s("Medium", "Writing", "https://medium.com/@{}"),
        s("Substack", "Writing", "https://{}.substack.com/"),
        s("WordPress", "Writing", "https://{}.wordpress.com/"),
        s("Blogger", "Writing", "https://{}.blogspot.com/"),
        s("LiveJournal", "Writing", "https://{}.livejournal.com/"),
        s("Habr", "Writing", "https://habr.com/en/users/{}/"),
        s("Wattpad", "Writing", "https://www.wattpad.com/user/{}").api("https://www.wattpad.com/api/v3/users/{}?fields=username,name,description,numFollowers,numFollowing,numStoriesPublished,location,createDate,avatar").det(Det::JsonHas("/username")).ex(Ex::Json(&WATTPAD)),
        s("Goodreads", "Writing", "https://www.goodreads.com/{}"),
        s("Scribd", "Writing", "https://www.scribd.com/{}"),
        s("SlideShare", "Writing", "https://www.slideshare.net/{}"),
        s("Issuu", "Writing", "https://issuu.com/{}"),
        // ---------------- Creative ----------------
        s("DeviantArt", "Creative", "https://www.deviantart.com/{}"),
        s("Behance", "Creative", "https://www.behance.net/{}"),
        s("Dribbble", "Creative", "https://dribbble.com/{}"),
        s("ArtStation", "Creative", "https://www.artstation.com/{}").api("https://www.artstation.com/users/{}/quick.json").det(Det::JsonHas("/username")).ex(Ex::Json(&ARTSTATION)),
        s("500px", "Creative", "https://500px.com/p/{}"),
        s("Unsplash", "Creative", "https://unsplash.com/@{}"),
        s("VSCO", "Creative", "https://vsco.co/{}/gallery"),
        s("Itch.io", "Creative", "https://{}.itch.io/"),
        s("Gumroad", "Creative", "https://{}.gumroad.com/"),
        s("Carrd", "Creative", "https://{}.carrd.co/"),
        s("Ko-fi", "Creative", "https://ko-fi.com/{}"),
        s("BuyMeACoffee", "Creative", "https://www.buymeacoffee.com/{}"),
        s("Patreon", "Creative", "https://www.patreon.com/{}"),
        // ---------------- Video, Streaming & Music ----------------
        s("YouTube", "Video", "https://www.youtube.com/@{}").hdr(YT).ex(Ex::Body),
        s("Twitch", "Video", "https://www.twitch.tv/{}").api("https://decapi.me/twitch/followcount/{}").det(Det::Numeric).ex(Ex::Decapi).nohandle(),
        s("Kick", "Video", "https://kick.com/{}").api("https://kick.com/api/v1/channels/{}").det(Det::JsonHas("/id")).ex(Ex::Json(&KICK)),
        s("Vimeo", "Video", "https://vimeo.com/{}"),
        s("Dailymotion", "Video", "https://www.dailymotion.com/{}").api("https://api.dailymotion.com/user/{}?fields=username,screenname,description,followers_total,following_total,videos_total,created_time,avatar_360_url,city").det(Det::JsonHas("/username")).ex(Ex::Json(&DAILYMOTION)),
        s("Rumble", "Video", "https://rumble.com/user/{}"),
        s("SoundCloud", "Music", "https://soundcloud.com/{}").ex(Ex::Keys),
        s("Bandcamp", "Music", "https://bandcamp.com/{}"),
        s("Mixcloud", "Music", "https://www.mixcloud.com/{}/").api("https://api.mixcloud.com/{}/").det(Det::JsonHas("/username")).ex(Ex::Json(&MIXCLOUD)),
        s("Last.fm", "Music", "https://www.last.fm/user/{}"),
        s("Genius", "Music", "https://genius.com/{}"),
        s("Smule", "Music", "https://www.smule.com/{}"),
        s("Letterboxd", "Video", "https://letterboxd.com/{}/"),
        s("Trakt", "Video", "https://trakt.tv/users/{}"),
        s("MyAnimeList", "Video", "https://myanimelist.net/profile/{}").api("https://api.jikan.moe/v4/users/{}").det(Det::JsonHas("/data/username")).ex(Ex::Json(&JIKAN)),
        // ---------------- Gaming ----------------
        s("Steam", "Gaming", "https://steamcommunity.com/id/{}").det(Det::Message(&["the specified profile could not be found"])),
        s("Roblox", "Gaming", "https://www.roblox.com/user.aspx?username={}").det(Det::FinalUrl("/users/")),
        s("Chess.com", "Gaming", "https://www.chess.com/member/{}").api("https://api.chess.com/pub/player/{}").ex(Ex::Json(&CHESS)),
        s("Lichess", "Gaming", "https://lichess.org/@/{}").api("https://lichess.org/api/user/{}").ex(Ex::Json(&LICHESS)),
        s("Minecraft", "Gaming", "https://namemc.com/profile/{}").api("https://api.mojang.com/users/profiles/minecraft/{}").det(Det::JsonHas("/id")).ex(Ex::Json(&MINECRAFT)),
        s("osu!", "Gaming", "https://osu.ppy.sh/users/{}"),
        s("Speedrun.com", "Gaming", "https://www.speedrun.com/users/{}").api("https://www.speedrun.com/api/v1/users/{}").det(Det::JsonHas("/data/id")).ex(Ex::Json(&SPEEDRUN)),
        s("Newgrounds", "Gaming", "https://{}.newgrounds.com/"),
        s("GameJolt", "Gaming", "https://gamejolt.com/@{}"),
        // ---------------- Adult / NSFW ----------------
        s("Pornhub", "", "https://www.pornhub.com/users/{}").nsfw(),
        s("XVideos", "", "https://www.xvideos.com/profiles/{}").nsfw(),
        s("XNXX", "", "https://www.xnxx.com/profile/{}").nsfw(),
        s("XHamster", "", "https://xhamster.com/users/{}").nsfw(),
        s("RedTube", "", "https://www.redtube.com/users/{}").nsfw(),
        s("SpankBang", "", "https://spankbang.com/profile/{}").nsfw(),
        s("Eporner", "", "https://www.eporner.com/profile/{}/").nsfw(),
        s("Motherless", "", "https://motherless.com/m/{}").nsfw(),
        s("OnlyFans", "", "https://onlyfans.com/{}").nsfw(),
        s("Fansly", "", "https://fansly.com/{}").api("https://apiv3.fansly.com/api/v1/account?usernames={}").det(Det::JsonHas("/response/0")).ex(Ex::Json(&FANSLY)).nsfw(),
        s("Chaturbate", "", "https://chaturbate.com/{}/").nsfw(),
        s("Stripchat", "", "https://stripchat.com/{}").nsfw(),
        s("CamSoda", "", "https://www.camsoda.com/{}").nsfw(),
        s("RedGifs", "", "https://www.redgifs.com/users/{}").nsfw(),
        s("ManyVids", "", "https://www.manyvids.com/Profile/{}/").nsfw(),
        s("Erome", "", "https://www.erome.com/{}").nsfw(),
        s("Fapello", "", "https://fapello.com/{}/").nsfw(),
        s("ImageFap", "", "https://www.imagefap.com/profile/{}").nsfw(),
        s("Hentai Foundry", "", "https://www.hentai-foundry.com/user/{}/profile").nsfw(),
    ]
}

// ---- user supplied sites ----------------------------------------------------

#[derive(Deserialize)]
struct CustomSite {
    name: String,
    category: Option<String>,
    url: String,
    detect: Option<String>,
    markers: Option<Vec<String>>,
    nsfw: Option<bool>,
}

fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

fn load_custom(path: &Path) -> Vec<Site> {
    let raw = match fs::read_to_string(path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{} cannot read {}: {}", "[!]".yellow(), path.display(), e);
            return vec![];
        }
    };
    let list: Vec<CustomSite> = match serde_json::from_str(&raw) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("{} invalid custom sites JSON: {}", "[!]".yellow(), e);
            return vec![];
        }
    };
    list.into_iter()
        .map(|c| {
            let m: Vec<&'static str> = c.markers.unwrap_or_default().into_iter().map(leak).collect();
            let first: &'static str = m.first().copied().unwrap_or("");
            let det = match c.detect.as_deref().unwrap_or("status") {
                "message" => Det::Message(Box::leak(m.into_boxed_slice())),
                "bodyhas" => Det::BodyHas(first),
                "finalurl" => Det::FinalUrl(first),
                _ => Det::Status,
            };
            let mut site = s(leak(c.name), leak(c.category.unwrap_or_else(|| "Custom".into())), leak(c.url)).det(det);
            if c.nsfw.unwrap_or(false) {
                site = site.nsfw();
            }
            site
        })
        .collect()
}

// ============================================================================
// SMALL HELPERS
// ============================================================================

fn pct(sv: &str) -> String {
    let mut o = String::new();
    for b in sv.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{:02X}", b));
        }
    }
    o
}

fn fmt_count(n: u64) -> String {
    let t = n.to_string();
    let mut o = String::new();
    for (i, c) in t.chars().enumerate() {
        if i > 0 && (t.len() - i) % 3 == 0 {
            o.push(',');
        }
        o.push(c);
    }
    o
}

fn ymd(secs: i64) -> String {
    let z = secs.div_euclid(86400) + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{:02}-{:02}", if m <= 2 { y + 1 } else { y }, m, d)
}

fn decode_entities(t: &str) -> String {
    t.replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&nbsp;", " ")
}

fn clean(t: &str, max: usize) -> Option<String> {
    let no_tags = re!(r"(?s)<[^>]*>").replace_all(t, " ").to_string();
    let c = decode_entities(&no_tags).split_whitespace().collect::<Vec<_>>().join(" ");
    if c.is_empty() || c == "null" {
        return None;
    }
    if c.chars().count() > max {
        Some(format!("{}…", c.chars().take(max).collect::<String>()))
    } else {
        Some(c)
    }
}

fn meta(html: &str, key: &str) -> Option<String> {
    for tag in re!(r"(?is)<meta\s[^>]*>").find_iter(html) {
        let (mut k, mut v) = (None, None);
        for c in re!(r#"(?is)(property|name|content)\s*=\s*(?:"([^"]*)"|'([^']*)')"#).captures_iter(tag.as_str()) {
            let val = c.get(2).or(c.get(3)).map(|m| m.as_str().to_string());
            match c[1].to_lowercase().as_str() {
                "content" => v = val,
                _ => {
                    if k.is_none() {
                        k = val
                    }
                }
            }
        }
        if let (Some(k), Some(v)) = (k, v) {
            if k.eq_ignore_ascii_case(key) && !v.trim().is_empty() {
                return Some(v);
            }
        }
    }
    None
}

fn html_title(html: &str) -> Option<String> {
    re!(r"(?is)<title[^>]*>(.*?)</title>")
        .captures(html)
        .and_then(|c| clean(&c[1], 200))
}

fn rand_name(salt: &str) -> String {
    let mut x: u64 = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(1) ^ 0x9E37_79B9_7F4A_7C15;
    for b in salt.bytes() {
        x = x.rotate_left(5) ^ (b as u64).wrapping_mul(0x0100_0000_01B3);
    }
    if x == 0 {
        x = 88172645463325252;
    }
    let chars = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut o = String::from("zq");
    for _ in 0..11 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        o.push(chars[(x % 36) as usize] as char);
    }
    o
}

fn short(e: String) -> String {
    e.chars().take(90).collect()
}

fn reg_domain(url: &str) -> String {
    let host = url.split("://").nth(1).unwrap_or(url).split(['/', '?', '#']).next().unwrap_or("");
    let host = host.split('@').last().unwrap_or(host).split(':').next().unwrap_or(host);
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() >= 2 {
        format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]).to_lowercase()
    } else {
        host.to_lowercase()
    }
}

// ============================================================================
// FETCH + VERIFICATION ENGINE
// ============================================================================

struct Fetched {
    status: u16,
    final_url: String,
    body: String,
    ms: u128,
}

async fn fetch(client: &Client, site: &Site, user: &str, retries: u32) -> Result<Fetched, String> {
    let url = site.api.unwrap_or(site.url).replace("{}", &pct(user));
    let mut attempt = 0u32;
    loop {
        let start = Instant::now();
        let mut rb = client.get(&url);
        for (k, v) in site.hdrs {
            rb = rb.header(*k, *v);
        }
        if site.name == "GitHub" {
            if let Ok(t) = env::var("GITHUB_TOKEN") {
                rb = rb.header("Authorization", format!("Bearer {}", t));
            }
        }
        match rb.send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let final_url = resp.url().to_string();
                match resp.bytes().await {
                    Ok(b) => {
                        if (status == 429 || status >= 500) && attempt < retries {
                            attempt += 1;
                            tokio::time::sleep(Duration::from_millis(600 * attempt as u64)).await;
                            continue;
                        }
                        let cut = b.len().min(3_000_000);
                        return Ok(Fetched {
                            status,
                            final_url,
                            body: String::from_utf8_lossy(&b[..cut]).to_string(),
                            ms: start.elapsed().as_millis(),
                        });
                    }
                    Err(e) => {
                        if attempt < retries {
                            attempt += 1;
                            continue;
                        }
                        return Err(e.to_string());
                    }
                }
            }
            Err(e) => {
                if attempt < retries {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(400 * attempt as u64)).await;
                    continue;
                }
                return Err(e.to_string());
            }
        }
    }
}

fn blocked(f: &Fetched) -> Option<String> {
    if matches!(f.status, 401 | 403 | 407 | 429 | 451 | 503 | 999) {
        return Some(format!("HTTP {} — bot shield / rate limit / login wall", f.status));
    }
    let head: String = f.body.chars().take(6000).collect::<String>().to_lowercase();
    for m in [
        "just a moment...",
        "cf-chl",
        "attention required! | cloudflare",
        "verify you are human",
        "px-captcha",
        "are you a robot",
        "enable javascript and cookies to continue",
    ] {
        if head.contains(m) {
            return Some("anti-bot challenge page served".into());
        }
    }
    None
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        Value::String(s) => !s.is_empty(),
        Value::Number(_) => true,
    }
}

fn signal(site: &Site, user: &str, f: &Fetched) -> bool {
    if !(200..300).contains(&f.status) {
        return false;
    }
    match site.det {
        Det::Status => true,
        Det::Message(errs) => {
            let bl = f.body.to_lowercase();
            !errs.iter().any(|e| bl.contains(&e.to_lowercase()))
        }
        Det::BodyHas(m) => f.body.to_lowercase().contains(&m.replace("{}", &user.to_lowercase()).to_lowercase()),
        Det::FinalUrl(sub) => f.final_url.to_lowercase().contains(sub),
        Det::JsonHas(p) => serde_json::from_str::<Value>(&f.body)
            .ok()
            .and_then(|v| v.pointer(p).map(truthy))
            .unwrap_or(false),
        Det::Numeric => f.body.trim().parse::<u64>().is_ok(),
    }
}

const BAD_URL: &[&str] = &[
    "/login", "/signin", "/sign-in", "/signup", "/sign-up", "/register", "/join", "captcha", "consent.",
    "/challenge", "/not-found", "/notfound", "/404", "/error", "/suspended", "/banned", "/age-verification",
    "/accounts/login", "/i/flow",
];
const DEAD_TITLE: &[&str] = &[
    "page not found", "not found", "404", "doesn't exist", "does not exist", "suspended", "banned",
    "deactivated", "has been removed", "no longer available", "unavailable", "access denied",
    "account not found", "user not found", "profile not found", "this page isn't available",
    "age verification", "sign in", "log in", "login",
];

fn gate(site: &Site, user: &str, f: &Fetched) -> Result<(), String> {
    let ul = user.to_lowercase();
    let fu = f.final_url.to_lowercase().replace(&ul, "@");
    if !matches!(site.det, Det::FinalUrl(_)) {
        for b in BAD_URL {
            if fu.contains(b) {
                return Err(format!("redirected to a login/error page ({})", f.final_url));
            }
        }
    }
    let tpl = site.api.unwrap_or(site.url);
    let a = reg_domain(&tpl.replace("{}", "x"));
    let b = reg_domain(&f.final_url);
    if a != b {
        return Err(format!("redirected off-site to {}", b));
    }
    let trimmed = f.body.trim_start();
    let is_json = trimmed.starts_with('{') || trimmed.starts_with('[');
    if !is_json && !matches!(site.det, Det::Numeric) {
        if let Some(t) = html_title(&f.body) {
            let tl = t.to_lowercase().replace(&ul, "@");
            for d in DEAD_TITLE {
                if tl.contains(d) {
                    return Err(format!("page title says '{}'", t.chars().take(60).collect::<String>()));
                }
            }
        }
    }
    if site.handle && !f.body.to_lowercase().contains(&ul) {
        return Err("username not present in the returned profile".into());
    }
    Ok(())
}

// ---------------- profile extraction ----------------

fn jraw(v: &Value, p: &str) -> Option<String> {
    if p.is_empty() {
        return None;
    }
    match v.pointer(p)? {
        Value::String(sv) => Some(sv.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn jnice(v: &Value, p: &str) -> Option<String> {
    if p.is_empty() {
        return None;
    }
    match v.pointer(p)? {
        Value::Number(n) => match n.as_u64() {
            Some(u) => Some(fmt_count(u)),
            None => Some(n.to_string()),
        },
        Value::String(sv) => clean(sv, 160),
        Value::Bool(b) => Some(if *b { "yes".into() } else { "no".into() }),
        _ => None,
    }
}

fn jdate(v: &Value, p: &str) -> Option<String> {
    if p.is_empty() {
        return None;
    }
    match v.pointer(p)? {
        Value::Number(n) => {
            let x = n.as_f64()? as i64;
            Some(ymd(if x > 100_000_000_000 { x / 1000 } else { x }))
        }
        Value::String(sv) => {
            if sv.len() >= 10 && sv.as_bytes()[4] == b'-' {
                Some(sv[..10].to_string())
            } else {
                clean(sv, 40)
            }
        }
        _ => None,
    }
}

fn extract_json(m: &JMap, body: &str) -> (Profile, Option<String>) {
    let mut p = Profile { posts_label: m.posts_label.to_string(), ..Default::default() };
    let v: Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => return (p, None),
    };
    p.name = jnice(&v, m.name);
    p.bio = jnice(&v, m.bio).and_then(|b| clean(&b, 220));
    p.location = jnice(&v, m.loc);
    p.joined = jdate(&v, m.joined);
    p.followers = jnice(&v, m.followers);
    p.following = jnice(&v, m.following);
    p.posts = jnice(&v, m.posts);
    p.avatar = jraw(&v, m.avatar);
    for (label, ptr) in m.extra {
        if let Some(val) = jnice(&v, ptr) {
            p.extra.insert(label.to_string(), val);
        }
    }
    for (ptr, bad) in m.dead {
        if let Some(val) = jraw(&v, ptr) {
            if val.to_lowercase().starts_with(bad) {
                return (p, Some(format!("account flagged {}='{}'", ptr, val)));
            }
        }
    }
    (p, None)
}

fn apply_counts(p: &mut Profile, hay: &str) {
    let rx = re!(r"(?i)(\d[\d.,]*\s?[KMB]?)\s+(followers?|following|posts?|subscribers?|videos?|likes?|friends?|fans?|photos?|tracks?|repos(?:itories)?|stories|pins|reviews|karma)\b");
    for c in rx.captures_iter(hay) {
        let n = c[1].replace(' ', "");
        match c[2].to_lowercase().as_str() {
            "follower" | "followers" | "subscriber" | "subscribers" | "fan" | "fans" => {
                if p.followers.is_none() {
                    p.followers = Some(n)
                }
            }
            "following" => {
                if p.following.is_none() {
                    p.following = Some(n)
                }
            }
            "post" | "posts" => {
                if p.posts.is_none() {
                    p.posts = Some(n)
                }
            }
            other => {
                let mut l = other.to_string();
                if let Some(f) = l.get_mut(0..1) {
                    f.make_ascii_uppercase();
                }
                p.extra.entry(l).or_insert(n);
            }
        }
    }
}

fn key_num(body: &str, rx: &Regex) -> Option<String> {
    rx.captures(body).and_then(|c| c[1].parse::<u64>().ok()).map(fmt_count)
}

fn extract_html(body: &str, keys: bool) -> Profile {
    let mut p = Profile { posts_label: "Posts".into(), ..Default::default() };
    let title = html_title(body);
    p.name = meta(body, "og:title").and_then(|t| clean(&t, 100)).or(title.clone());
    let desc = meta(body, "og:description")
        .or_else(|| meta(body, "description"))
        .or_else(|| meta(body, "twitter:description"));
    p.bio = desc.as_deref().and_then(|d| clean(d, 220));
    p.avatar = meta(body, "og:image").or_else(|| meta(body, "twitter:image"));
    let hay = format!("{} | {} | {}", desc.unwrap_or_default(), p.name.clone().unwrap_or_default(), title.unwrap_or_default());
    apply_counts(&mut p, &hay);
    if keys {
        if p.followers.is_none() {
            p.followers = key_num(body, re!(r#""(?:followers_count|follower_count|followerCount|followersCount|numFollowers)"\s*:\s*(\d+)"#));
        }
        if p.following.is_none() {
            p.following = key_num(body, re!(r#""(?:following_count|followings_count|followingCount|followingsCount)"\s*:\s*(\d+)"#));
        }
        if p.posts.is_none() {
            p.posts = key_num(body, re!(r#""(?:videoCount|video_count|track_count|pin_count|post_count|media_count)"\s*:\s*(\d+)"#));
        }
        if let Some(h) = key_num(body, re!(r#""(?:heartCount|likes_count|total_likes)"\s*:\s*(\d+)"#)) {
            p.extra.insert("Likes".into(), h);
        }
    }
    p
}

fn extract(site: &Site, f: &Fetched) -> (Profile, Option<String>) {
    match site.ex {
        Ex::Json(m) => extract_json(m, &f.body),
        Ex::Html => (extract_html(&f.body, false), None),
        Ex::Keys => (extract_html(&f.body, true), None),
        Ex::Body => {
            let mut p = extract_html(&f.body, false);
            apply_counts(&mut p, &f.body);
            (p, None)
        }
        Ex::Telegram => {
            let mut p = Profile { posts_label: "Posts".into(), ..Default::default() };
            p.name = re!(r#"(?s)class="tgme_page_title"[^>]*>\s*(?:<span[^>]*>)?([^<]+)"#).captures(&f.body).and_then(|c| clean(&c[1], 100));
            p.bio = re!(r#"(?s)class="tgme_page_description[^"]*"[^>]*>(.*?)</div>"#).captures(&f.body).and_then(|c| clean(&c[1], 220));
            p.avatar = meta(&f.body, "og:image");
            if let Some(c) = re!(r#"(?s)class="tgme_page_extra"[^>]*>([^<]+)"#).captures(&f.body) {
                let e = clean(&c[1], 60).unwrap_or_default();
                let low = e.to_lowercase();
                let num: String = e.chars().take_while(|ch| ch.is_ascii_digit() || *ch == ' ' || *ch == '\u{a0}').collect::<String>().replace([' ', '\u{a0}'], "");
                if low.contains("subscriber") || low.contains("member") {
                    p.followers = Some(num).filter(|n| !n.is_empty());
                    p.extra.insert("Type".into(), "channel / group".into());
                } else if low.starts_with('@') {
                    p.extra.insert("Handle".into(), e);
                }
            }
            (p, None)
        }
        Ex::Decapi => {
            let mut p = Profile { posts_label: "Posts".into(), ..Default::default() };
            p.followers = f.body.trim().parse::<u64>().ok().map(fmt_count);
            (p, None)
        }
    }
}

// ---------------- per-site check ----------------

async fn check_site(client: Arc<Client>, site: Site, user: String, retries: u32) -> ScanResult {
    let mut r = ScanResult {
        username: user.clone(),
        site: site.name.to_string(),
        category: site.cat.to_string(),
        is_nsfw: site.nsfw,
        url: site.url.replace("{}", &user),
        status: St::Error,
        reason: String::new(),
        http_status: 0,
        latency_ms: 0,
        profile: None,
    };
    let real = match fetch(&client, &site, &user, retries).await {
        Ok(f) => f,
        Err(e) => {
            r.reason = format!("connection error: {}", short(e));
            return r;
        }
    };
    r.http_status = real.status;
    r.latency_ms = real.ms;

    if let Some(why) = blocked(&real) {
        r.status = St::Blocked;
        r.reason = why;
        return r;
    }
    if !signal(&site, &user, &real) {
        r.status = St::NotFound;
        r.reason = format!("HTTP {} — no account signal", real.status);
        return r;
    }
    if let Err(why) = gate(&site, &user, &real) {
        r.status = St::NotFound;
        r.reason = why;
        return r;
    }

    // Control probe: a random, certainly-unregistered handle must be REJECTED by the same logic.
    let ctl = rand_name(site.name);
    match fetch(&client, &site, &ctl, retries).await {
        Err(e) => {
            r.status = St::Unverifiable;
            r.reason = format!("control probe failed: {}", short(e));
            return r;
        }
        Ok(c) => {
            if blocked(&c).is_some() {
                r.status = St::Unverifiable;
                r.reason = "control probe was blocked — cannot prove the result".into();
                return r;
            }
            if signal(&site, &ctl, &c) && gate(&site, &ctl, &c).is_ok() {
                r.status = St::Unverifiable;
                r.reason = "site answers 'exists' for random usernames too (soft-404 / login wall)".into();
                return r;
            }
        }
    }

    let (profile, dead) = extract(&site, &real);
    r.profile = Some(profile);
    if let Some(d) = dead {
        r.status = St::Inactive;
        r.reason = d;
        return r;
    }
    r.status = St::Verified;
    r.reason = format!("HTTP {} · control probe rejected · handle matched in profile", real.status);
    r
}

// ============================================================================
// SCAN DRIVER + OUTPUT
// ============================================================================

fn valid_username(u: &str) -> bool {
    !u.is_empty() && u.len() <= 64 && !u.chars().any(|c| c.is_whitespace() || "/\\?#&%\"'<>".contains(c))
}

fn print_card(r: &ScanResult) {
    let cat = if r.is_nsfw { r.category.red().bold() } else { r.category.blue().bold() };
    println!("{} {}  {}  {}", "┌─ ✔".green().bold(), r.site.green().bold(), format!("[{}]", cat).normal(), r.url.underline());
    if let Some(p) = &r.profile {
        let line = |k: &str, v: &Option<String>| {
            if let Some(v) = v {
                println!("│  {:<11}: {}", k.dimmed(), v);
            }
        };
        line("Name", &p.name.as_ref().map(|n| n.yellow().to_string()));
        let mut counts = vec![];
        if let Some(f) = &p.followers { counts.push(format!("{} {}", "Followers".dimmed(), f.cyan().bold())); }
        if let Some(f) = &p.following { counts.push(format!("{} {}", "Following".dimmed(), f.cyan().bold())); }
        if let Some(f) = &p.posts { counts.push(format!("{} {}", p.posts_label.dimmed(), f.cyan().bold())); }
        if !counts.is_empty() {
            println!("│  {:<11}: {}", "Stats".dimmed(), counts.join("   "));
        }
        line("Bio / About", &p.bio);
        line("Location", &p.location);
        line("Joined", &p.joined);
        for (k, v) in &p.extra {
            println!("│  {:<11}: {}", k.dimmed(), v);
        }
        line("Avatar", &p.avatar);
    }
    println!("└─ {} {} ms · {}\n", "proof".dimmed(), r.latency_ms, r.reason.dimmed());
}

async fn run_scan(a: ScanArgs) {
    let mut sites = builtin_sites();
    if let Some(c) = &a.custom {
        sites.extend(load_custom(c));
    }
    if !a.nsfw {
        sites.retain(|x| !x.nsfw);
    }
    if let Some(list) = &a.sites {
        let wanted: Vec<String> = list.split(',').map(|x| x.trim().to_lowercase()).filter(|x| !x.is_empty()).collect();
        sites.retain(|x| wanted.iter().any(|w| x.name.to_lowercase().contains(w)));
    }
    if let Some(cat) = &a.category {
        let c = cat.to_lowercase();
        sites.retain(|x| x.cat.to_lowercase().contains(&c));
    }

    if a.list_sites {
        println!("\n{} {} sites in the active database:\n", "[*]".cyan().bold(), sites.len());
        for x in &sites {
            println!("  {:<30} {:<12} {}", x.name.green(), x.cat, x.url.dimmed());
        }
        println!();
        return;
    }
    if a.usernames.is_empty() {
        println!("Usage:\n  rustscanner <username> [more usernames]   scan & show only verified live accounts\n  rustscanner <username> --all               also show rejected sites with the reason\n  rustscanner --list-sites                    show the site database\n  rustscanner send|receive|host|connect       file transfer\n  rustscanner uninstall                       remove RustScanner completely\n  rustscanner --help");
        return;
    }
    if sites.is_empty() {
        eprintln!("{} no sites match your filters.", "[!]".red().bold());
        return;
    }

    let mut cb = Client::builder()
        .timeout(Duration::from_secs(a.timeout))
        .connect_timeout(Duration::from_secs(a.timeout.min(8)))
        .redirect(Policy::limited(5))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
        .default_headers({
            let mut h = reqwest::header::HeaderMap::new();
            h.insert("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8".parse().unwrap());
            h.insert("Accept-Language", "en-US,en;q=0.9".parse().unwrap());
            h
        });
    if let Some(px) = &a.proxy {
        match reqwest::Proxy::all(px) {
            Ok(p) => cb = cb.proxy(p),
            Err(e) => {
                eprintln!("{} bad proxy: {}", "[!]".red().bold(), e);
                return;
            }
        }
    }
    let client = Arc::new(cb.build().expect("failed to build HTTP client"));
    let mut all_out: Vec<ScanResult> = vec![];

    for raw in &a.usernames {
        let user = raw.trim_start_matches('@').to_string();
        if !valid_username(&user) {
            eprintln!("{} skipping invalid username '{}'", "[!]".yellow().bold(), raw);
            continue;
        }
        println!(
            "\n{} Target: {} │ Sites: {} │ NSFW: {} │ Workers: {}\n",
            "[*]".cyan().bold(),
            user.yellow().bold(),
            sites.len().to_string().green().bold(),
            if a.nsfw { "ON".red().bold() } else { "OFF".dimmed() },
            a.concurrency.to_string().cyan()
        );
        let pb = ProgressBar::new(sites.len() as u64);
        pb.set_style(
            ProgressStyle::default_bar()
                .template("{spinner:.cyan} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} {msg}")
                .unwrap()
                .progress_chars("█▓░"),
        );
        let started = Instant::now();
        let retries = a.retries;
        let mut results: Vec<ScanResult> = stream::iter(sites.clone())
            .map(|site| {
                let c = Arc::clone(&client);
                let u = user.clone();
                async move { check_site(c, site, u, retries).await }
            })
            .buffer_unordered(a.concurrency.max(1))
            .inspect(|r| {
                pb.inc(1);
                if r.status == St::Verified {
                    pb.set_message(format!("✔ latest: {}", r.site));
                }
            })
            .collect()
            .await;
        pb.finish_and_clear();

        results.sort_by(|x, y| x.category.cmp(&y.category).then(x.site.cmp(&y.site)));
        let verified: Vec<&ScanResult> = results.iter().filter(|r| r.status == St::Verified).collect();

        println!("{}", "═".repeat(86).cyan());
        println!("  {}", format!("VERIFIED LIVE ACCOUNTS FOR '{}'", user).bold());
        println!("{}\n", "═".repeat(86).cyan());
        if verified.is_empty() {
            println!("  {}\n", "No account could be verified as live on any checked site.".dimmed());
        }
        for r in &verified {
            print_card(r);
        }
        if a.all {
            println!("{}", "─".repeat(86).dimmed());
            println!("  {}", "REJECTED / UNCONFIRMED (not shown as accounts)".dimmed().bold());
            for r in results.iter().filter(|r| r.status != St::Verified) {
                println!("  {:<28} {:<14} {}", r.site.dimmed(), r.status.label().dimmed(), r.reason.dimmed());
            }
            println!();
        }
        let count = |s: St| results.iter().filter(|r| r.status == s).count();
        println!(
            "{} {:.1}s │ {} verified │ {} not found │ {} dead │ {} blocked │ {} unverifiable │ {} errors\n",
            "[✔]".green().bold(),
            started.elapsed().as_secs_f64(),
            count(St::Verified).to_string().green().bold(),
            count(St::NotFound),
            count(St::Inactive),
            count(St::Blocked),
            count(St::Unverifiable),
            count(St::Error)
        );
        if a.all {
            all_out.extend(results.into_iter());
        } else {
            all_out.extend(results.into_iter().filter(|r| r.status == St::Verified));
        }
    }

    if let Some(path) = &a.output {
        match serde_json::to_string_pretty(&all_out) {
            Ok(j) => match fs::write(path, j) {
                Ok(_) => println!("{} JSON report saved to {}\n", "[💾]".cyan(), path.display().to_string().bold()),
                Err(e) => eprintln!("{} could not write {}: {}", "[✘]".red().bold(), path.display(), e),
            },
            Err(e) => eprintln!("{} serialize error: {}", "[✘]".red().bold(), e),
        }
    }
}

// ============================================================================
// UNINSTALL
// ============================================================================

fn default_install_dir() -> PathBuf {
    if let Ok(l) = env::var("LOCALAPPDATA") {
        PathBuf::from(l).join("RustScanner")
    } else if let Ok(h) = env::var("USERPROFILE").or_else(|_| env::var("HOME")) {
        PathBuf::from(h).join(".rustscanner")
    } else {
        PathBuf::from("RustScanner_Install")
    }
}

fn install_root() -> PathBuf {
    if let Ok(exe) = env::current_exe() {
        if let Some(bin) = exe.parent() {
            if bin.file_name().map(|n| n == "bin").unwrap_or(false) {
                if let Some(root) = bin.parent() {
                    if root.join("Cargo.toml").exists() {
                        return root.to_path_buf();
                    }
                }
            }
        }
    }
    default_install_dir()
}

fn do_uninstall(yes: bool) {
    let root = install_root();
    let bin = root.join("bin");
    let safe = root.join("Cargo.toml").exists()
        && root.file_name().map(|n| n.to_string_lossy().to_lowercase().contains("rustscanner")).unwrap_or(false);
    println!("\n{} This will remove RustScanner:", "[!]".yellow().bold());
    println!("    folder : {}", root.display());
    println!("    PATH   : {}", bin.display());
    if !safe {
        println!("\n{} Nothing to remove — RustScanner install folder not found (or failed safety check).", "[=]".cyan());
        return;
    }
    if !yes {
        print!("\nType 'yes' to uninstall: ");
        io::stdout().flush().ok();
        let mut ans = String::new();
        io::stdin().read_line(&mut ans).ok();
        if ans.trim().to_lowercase() != "yes" {
            println!("Cancelled.");
            return;
        }
    }

    // 1) PATH cleanup
    if cfg!(windows) {
        let ps = r#"$t='__BIN__'.TrimEnd('\'); $c=[Environment]::GetEnvironmentVariable('Path','User'); if($c){ $p=@($c -split ';' | Where-Object { $_ -ne '' -and $_.TrimEnd('\') -ne $t }); [Environment]::SetEnvironmentVariable('Path',($p -join ';'),'User'); Write-Output 'DONE' }"#
            .replace("__BIN__", &bin.to_string_lossy().replace('\'', "''"));
        match Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", &ps]).output() {
            Ok(_) => println!("{} Removed from Windows User PATH.", "[✔]".green()),
            Err(e) => eprintln!("{} Could not edit PATH automatically: {}", "[!]".yellow(), e),
        }
    } else if let Ok(home) = env::var("HOME") {
        for f in [".bashrc", ".zshrc", ".profile", ".bash_profile"] {
            let p = Path::new(&home).join(f);
            if let Ok(txt) = fs::read_to_string(&p) {
                if txt.contains("# rustscanner-path") {
                    let kept: Vec<&str> = txt.lines().filter(|l| !l.contains("# rustscanner-path")).collect();
                    let _ = fs::write(&p, kept.join("\n") + "\n");
                    println!("{} Cleaned {}", "[✔]".green(), p.display());
                }
            }
        }
    }

    // 2) Delete files
    if cfg!(windows) {
        // The running .exe is locked on Windows, so a detached helper deletes the folder after we exit.
        let cmdline = format!("ping 127.0.0.1 -n 3 >nul & rmdir /s /q \"{}\"", root.display());
        let mut c = Command::new("cmd");
        c.args(["/C", &cmdline]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            c.creation_flags(0x0000_0008 | 0x0800_0000); // DETACHED_PROCESS | CREATE_NO_WINDOW
        }
        match c.spawn() {
            Ok(_) => println!("{} Files will be deleted in a moment.", "[✔]".green()),
            Err(e) => eprintln!("{} Could not schedule deletion: {} — delete {} manually.", "[!]".yellow(), e, root.display()),
        }
    } else {
        match fs::remove_dir_all(&root) {
            Ok(_) => println!("{} Deleted {}", "[✔]".green(), root.display()),
            Err(e) => eprintln!("{} Could not delete {}: {}", "[!]".yellow(), root.display(), e),
        }
    }
    println!("\n{} RustScanner uninstalled. Open a NEW terminal for the PATH change to apply.", "[✔]".green().bold());
    println!("    (If you still have the original rustscanner.rs / rustscanner.exe you compiled, you can delete those too.)\n");
}

// ============================================================================
// FILE TRANSFER
// ============================================================================

fn compute_sha256(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn bar(total: u64, color: &str) -> ProgressBar {
    let pb = ProgressBar::new(total);
    pb.set_style(
        ProgressStyle::default_bar()
            .template(&format!("{{spinner:.{c}}} [{{elapsed_precise}}] [{{bar:40.{c}/black}}] {{bytes}}/{{total_bytes}} ({{bytes_per_sec}}, {{eta}})", c = color))
            .unwrap()
            .progress_chars("█▓░"),
    );
    pb
}

async fn internet_send_file(file_path: PathBuf) {
    if !file_path.is_file() {
        eprintln!("{} File not found: {}", "[✘]".red().bold(), file_path.display());
        return;
    }
    let filename = file_path.file_name().unwrap_or_default().to_string_lossy().to_string();
    let total = fs::metadata(&file_path).map(|m| m.len()).unwrap_or(0);
    println!("\n{} Preparing '{}' ({:.2} MB)...", "[*]".cyan().bold(), filename.yellow().bold(), total as f64 / 1048576.0);
    let sha = compute_sha256(&file_path).unwrap_or_default();
    println!("{} SHA-256: {}", "[🔒]".green(), sha.dimmed());
    let pb = bar(total, "green");
    let f = match TokioFile::open(&file_path).await {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{} {}", "[✘]".red().bold(), e);
            return;
        }
    };
    let pbc = pb.clone();
    let stream = ReaderStream::with_capacity(f, 131072).map(move |c| {
        if let Ok(ref d) = c {
            pbc.inc(d.len() as u64);
        }
        c
    });
    let res = Client::new()
        .put(format!("https://transfer.sh/{}", pct(&filename)))
        .header("Max-Downloads", "5")
        .header("Max-Days", "1")
        .body(reqwest::Body::wrap_stream(stream))
        .send()
        .await;
    pb.finish_and_clear();
    match res {
        Ok(r) if r.status().is_success() => {
            let link = r.text().await.unwrap_or_default().trim().to_string();
            println!("\n{}  TRANSFER READY — give the receiver this command:\n{}  rustscanner receive {}\n", "║".green(), "║".green(), link.cyan().bold());
        }
        Ok(r) => eprintln!("{} Relay HTTP {}. Try `rustscanner host <file>` for direct P2P.", "[✘]".red().bold(), r.status()),
        Err(e) => eprintln!("{} Upload error: {}", "[✘]".red().bold(), e),
    }
}

async fn internet_receive_file(url: String, out: Option<PathBuf>) {
    println!("\n{} Connecting to {}...", "[*]".cyan().bold(), url.underline());
    let resp = match Client::new().get(&url).send().await {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => return eprintln!("{} Server error: HTTP {}", "[✘]".red().bold(), r.status()),
        Err(e) => return eprintln!("{} Connection failed: {}", "[✘]".red().bold(), e),
    };
    let total = resp.content_length().unwrap_or(0);
    let name = url.split('/').last().filter(|n| !n.is_empty()).unwrap_or("downloaded_file").to_string();
    let dest = match out {
        Some(p) if p.is_dir() => p.join(&name),
        Some(p) => p,
        None => PathBuf::from(&name),
    };
    let pb = bar(total, "cyan");
    let mut file = match TokioFile::create(&dest).await {
        Ok(f) => f,
        Err(e) => return eprintln!("{} {}", "[✘]".red().bold(), e),
    };
    let mut stream = resp.bytes_stream();
    let mut hasher = Sha256::new();
    while let Some(item) = stream.next().await {
        let chunk: Bytes = match item {
            Ok(c) => c,
            Err(e) => return eprintln!("{} Stream interrupted: {}", "[✘]".red().bold(), e),
        };
        hasher.update(&chunk);
        let _ = file.write_all(&chunk).await;
        pb.inc(chunk.len() as u64);
    }
    let _ = file.flush().await;
    pb.finish_and_clear();
    println!("\n{} Saved to: {}\n{} SHA-256: {}\n", "[✔]".green().bold(), dest.display().to_string().bold(), "[🔒]".green(), hex::encode(hasher.finalize()).dimmed());
}

async fn tcp_host_file(file_path: PathBuf, port: u16) {
    if !file_path.is_file() {
        return eprintln!("{} File not found: {}", "[✘]".red().bold(), file_path.display());
    }
    let filename = file_path.file_name().unwrap_or_default().to_string_lossy().to_string();
    let size = fs::metadata(&file_path).map(|m| m.len()).unwrap_or(0);
    let header = TransferHeader { filename: filename.clone(), size, sha256: compute_sha256(&file_path).unwrap_or_default() };
    let hj = serde_json::to_vec(&header).unwrap();
    let listener = match TcpListener::bind(format!("0.0.0.0:{}", port)).await {
        Ok(l) => l,
        Err(e) => return eprintln!("{} Cannot bind port {}: {}", "[✘]".red().bold(), port, e),
    };
    println!("\n{} Hosting '{}' ({:.2} MB) on port {}\n{} Receiver: rustscanner connect <YOUR_IP>:{}\n", "[📡]".green().bold(), filename.yellow().bold(), size as f64 / 1048576.0, port, "[➜]".cyan(), port);
    if let Ok((mut sock, peer)) = listener.accept().await {
        println!("{} Receiver connected from {}", "[+]".green(), peer);
        let _ = sock.write_all(&(hj.len() as u32).to_be_bytes()).await;
        let _ = sock.write_all(&hj).await;
        let pb = bar(size, "green");
        let mut f = match TokioFile::open(&file_path).await {
            Ok(f) => f,
            Err(e) => return eprintln!("{} {}", "[✘]".red().bold(), e),
        };
        let mut buf = vec![0u8; 262144];
        loop {
            let n = f.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            if sock.write_all(&buf[..n]).await.is_err() {
                return eprintln!("{} Receiver disconnected.", "[✘]".red().bold());
            }
            pb.inc(n as u64);
        }
        let _ = sock.flush().await;
        pb.finish_and_clear();
        println!("{} Direct TCP transfer complete!\n", "[✔]".green().bold());
    }
}

async fn tcp_connect_file(addr: String, out_dir: PathBuf) {
    println!("\n{} Connecting directly to {}...", "[*]".cyan().bold(), addr);
    let mut sock = match TcpStream::connect(&addr).await {
        Ok(s) => s,
        Err(e) => return eprintln!("{} Connect failed: {}", "[✘]".red().bold(), e),
    };
    let mut lb = [0u8; 4];
    if sock.read_exact(&mut lb).await.is_err() {
        return eprintln!("{} Bad handshake.", "[✘]".red().bold());
    }
    let hl = u32::from_be_bytes(lb) as usize;
    if hl > 1_000_000 {
        return eprintln!("{} Refusing oversized header.", "[✘]".red().bold());
    }
    let mut hb = vec![0u8; hl];
    if sock.read_exact(&mut hb).await.is_err() {
        return eprintln!("{} Bad handshake.", "[✘]".red().bold());
    }
    let header: TransferHeader = match serde_json::from_slice(&hb) {
        Ok(h) => h,
        Err(_) => return eprintln!("{} Not a RustScanner host.", "[✘]".red().bold()),
    };
    let _ = fs::create_dir_all(&out_dir);
    // never trust a remote filename as a path
    let safe_name = Path::new(&header.filename).file_name().map(|n| n.to_owned()).unwrap_or_else(|| "received_file".into());
    let dest = out_dir.join(safe_name);
    println!("{} Receiving '{}' ({:.2} MB)...", "[↓]".green().bold(), header.filename.yellow().bold(), header.size as f64 / 1048576.0);
    let pb = bar(header.size, "cyan");
    let mut file = match TokioFile::create(&dest).await {
        Ok(f) => f,
        Err(e) => return eprintln!("{} {}", "[✘]".red().bold(), e),
    };
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 262144];
    let mut got = 0u64;
    while got < header.size {
        let n = sock.read(&mut buf).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        let _ = file.write_all(&buf[..n]).await;
        got += n as u64;
        pb.inc(n as u64);
    }
    let _ = file.flush().await;
    pb.finish_and_clear();
    let h = hex::encode(hasher.finalize());
    if got == header.size && h == header.sha256 {
        println!("\n{} Transfer complete & SHA-256 verified! Saved to {}\n", "[✔]".green().bold(), dest.display().to_string().bold());
    } else {
        eprintln!("\n{} Integrity check FAILED (got {} of {} bytes). Expected {}, computed {}\n", "[!]".red().bold(), got, header.size, header.sha256, h);
    }
}

// ============================================================================
// ENTRY
// ============================================================================

#[tokio::main]
async fn main() {
    #[cfg(windows)]
    let _ = colored::control::set_virtual_terminal(true);

    println!(
        "{}",
        r#"
  ____  _   _ ____ _____ ____   ____    _    _   _ _   _ _____ ____
 |  _ \| | | / ___|_   _/ ___| / ___|  / \  | \ | | \ | | ____|  _ \
 | |_) | | | \___ \ | | \___ \| |     / _ \ |  \| |  \| |  _| | |_) |
 |  _ <| |_| |___) || |  ___) | |___ / ___ \| |\  | |\  | |___|  _ <
 |_| \_\\___/|____/ |_| |____/ \____/_/   \_\_| \_|_| \_|_____|_| \_\
"#
        .cyan()
        .bold()
    );
    println!("  v{} — verified-only OSINT username scanner\n", VERSION);

    let cli = Cli::parse();
    match cli.command {
        Some(Commands::Scan(a)) => run_scan(a).await,
        Some(Commands::Send { file }) => internet_send_file(file).await,
        Some(Commands::Receive { url, out }) => internet_receive_file(url, out).await,
        Some(Commands::Host { file, port }) => tcp_host_file(file, port).await,
        Some(Commands::Connect { addr, out_dir }) => tcp_connect_file(addr, out_dir).await,
        Some(Commands::Uninstall { yes }) => do_uninstall(yes),
        None => run_scan(cli.scan).await,
    }
}
"#####;

const CARGO_TOML: &str = r#####"[package]
name = "rustscanner"
version = "3.0.0"
edition = "2021"

[dependencies]
clap = { version = "4.5", features = ["derive"] }
tokio = { version = "1", features = ["full"] }
reqwest = { version = "0.12", default-features = false, features = ["rustls-tls", "stream", "gzip", "brotli", "deflate", "http2", "socks"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
colored = "2"
indicatif = "0.17"
futures = "0.3"
sha2 = "0.10"
hex = "0.4"
tokio-util = { version = "0.7", features = ["io"] }
bytes = "1"
regex = "1"

[profile.release]
opt-level = 3
lto = true
codegen-units = 1
strip = true
panic = "abort"
"#####;

fn install_dir() -> PathBuf {
    if let Ok(l) = env::var("LOCALAPPDATA") {
        PathBuf::from(l).join("RustScanner")
    } else if let Ok(h) = env::var("USERPROFILE").or_else(|_| env::var("HOME")) {
        PathBuf::from(h).join(".rustscanner")
    } else {
        PathBuf::from("RustScanner_Install")
    }
}

fn exe_name() -> &'static str {
    if cfg!(windows) { "rustscanner.exe" } else { "rustscanner" }
}

fn cargo_ok() -> bool {
    Command::new("cargo")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn ensure_rust() -> bool {
    if cargo_ok() {
        return true;
    }
    if cfg!(windows) {
        println!("[*] Rust toolchain not found — installing Rustlang.Rustup via winget...");
        let _ = Command::new("winget")
            .args(["install", "--id", "Rustlang.Rustup", "-e", "--accept-package-agreements", "--accept-source-agreements"])
            .status();
        if let Ok(profile) = env::var("USERPROFILE") {
            let cargo_bin = Path::new(&profile).join(".cargo").join("bin");
            let old = env::var("PATH").unwrap_or_default();
            env::set_var("PATH", format!("{};{}", cargo_bin.display(), old));
            let _ = Command::new(cargo_bin.join("rustup.exe")).args(["default", "stable"]).status();
        }
        if cargo_ok() {
            return true;
        }
    }
    eprintln!("[!] Rust (cargo) is required. Install it from https://rustup.rs and run this again.");
    false
}

fn build_and_install(dir: &Path) -> bool {
    let src = dir.join("src");
    let bin = dir.join("bin");
    if fs::create_dir_all(&src).is_err() || fs::create_dir_all(&bin).is_err() {
        eprintln!("[!] Cannot create {}", dir.display());
        return false;
    }
    if fs::write(src.join("main.rs"), MAIN_RS).is_err() || fs::write(dir.join("Cargo.toml"), CARGO_TOML).is_err() {
        eprintln!("[!] Cannot write project files.");
        return false;
    }
    println!("[*] Building RustScanner (release + LTO). First build takes a few minutes...");
    let ok = Command::new("cargo")
        .args(["build", "--release"])
        .current_dir(dir)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        eprintln!("[!] Build failed.");
        return false;
    }
    let built = dir.join("target").join("release").join(exe_name());
    if let Err(e) = fs::copy(&built, bin.join(exe_name())) {
        eprintln!("[!] Could not install binary: {}", e);
        return false;
    }
    println!("[✔] Installed to {}", bin.join(exe_name()).display());
    true
}

fn ensure_path(bin: &Path) {
    if cfg!(windows) {
        let ps = r#"$bin='__BIN__'; $cur=[Environment]::GetEnvironmentVariable('Path','User'); if(-not $cur){$cur=''}; $parts=@($cur -split ';' | Where-Object { $_ -ne '' }); if(-not ($parts | Where-Object { $_.TrimEnd('\') -ieq $bin.TrimEnd('\') })){ [Environment]::SetEnvironmentVariable('Path',(($parts + $bin) -join ';'),'User'); Write-Output 'ADDED' } else { Write-Output 'EXISTS' }"#
            .replace("__BIN__", &bin.to_string_lossy().replace('\'', "''"));
        if let Ok(out) = Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", &ps]).output() {
            if String::from_utf8_lossy(&out.stdout).contains("ADDED") {
                println!("[✔] Added {} to your User PATH — open a NEW terminal to use `rustscanner` anywhere.", bin.display());
            }
        }
    } else if let Ok(home) = env::var("HOME") {
        let line = format!("export PATH=\"{}:$PATH\" # rustscanner-path\n", bin.display());
        let mut touched = false;
        for f in [".bashrc", ".zshrc"] {
            let p = Path::new(&home).join(f);
            if p.exists() {
                let txt = fs::read_to_string(&p).unwrap_or_default();
                if !txt.contains("# rustscanner-path") {
                    let _ = fs::write(&p, format!("{}\n{}", txt, line));
                    touched = true;
                }
            }
        }
        if !touched && !Path::new(&home).join(".bashrc").exists() && !Path::new(&home).join(".zshrc").exists() {
            let p = Path::new(&home).join(".profile");
            let txt = fs::read_to_string(&p).unwrap_or_default();
            if !txt.contains("# rustscanner-path") {
                let _ = fs::write(&p, format!("{}\n{}", txt, line));
                touched = true;
            }
        }
        if touched {
            println!("[✔] Added {} to PATH in your shell profile — open a new terminal.", bin.display());
        }
    }
}

fn forward(exe: &Path, args: &[String]) -> ! {
    let status = Command::new(exe).args(args).status();
    std::process::exit(status.map(|s| s.code().unwrap_or(0)).unwrap_or(1));
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let dir = install_dir();
    let installed = dir.join("bin").join(exe_name());

    // `rustscanner uninstall` must never trigger a rebuild.
    if matches!(args.first().map(|s| s.as_str()), Some("uninstall") | Some("--uninstall")) {
        if installed.exists() {
            let mut a = vec!["uninstall".to_string()];
            a.extend(args.iter().skip(1).cloned());
            forward(&installed, &a);
        }
        println!("[=] RustScanner is not installed (nothing at {}).", dir.display());
        return;
    }

    let up_to_date = installed.exists()
        && fs::read_to_string(dir.join("src").join("main.rs")).map(|s| s == MAIN_RS).unwrap_or(false)
        && fs::read_to_string(dir.join("Cargo.toml")).map(|s| s == CARGO_TOML).unwrap_or(false);

    let mut just_built = false;
    if !up_to_date {
        if !ensure_rust() || !build_and_install(&dir) {
            std::process::exit(1);
        }
        just_built = true;
    }
    ensure_path(&dir.join("bin"));

    if args.is_empty() {
        if just_built {
            println!("\n[*] Running a verification scan on the sample handle 'octocat'...\n");
            forward(&installed, &["octocat".to_string(), "--sites".to_string(), "github,npm,reddit".to_string()]);
        }
        forward(&installed, &["--help".to_string()]);
    }
    forward(&installed, &args);
}
