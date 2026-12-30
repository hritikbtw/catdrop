// CPace-X25519-SHA512 password-authenticated key exchange (draft-irtf-cfrg-cpace)
// + 2048-word human-readable pairing code generator for CatDrop's pure-JS engine.
// Uses TweetNaCl's scalarMult, hash (SHA-512), randomBytes, and verify.

import { concatBytes, enc, getNacl } from "./crypto";
import type { KeyPair } from "./types";

const P = (1n << 255n) - 19n;
const A = 486662n;
const P_MINUS_2 = P - 2n;
const P_MINUS_1_HALF = (P - 1n) >> 1n;

function mod(x: bigint): bigint {
  const r = x % P;
  return r < 0n ? r + P : r;
}

function modPow(base: bigint, exp: bigint): bigint {
  let result = 1n;
  let b = mod(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % P;
    b = (b * b) % P;
    e >>= 1n;
  }
  return result;
}

function modInv(x: bigint): bigint {
  return modPow(x, P_MINUS_2);
}

function isSquare(x: bigint): boolean {
  const v = mod(x);
  return v === 0n || modPow(v, P_MINUS_1_HALF) === 1n;
}

function bytesToBigIntLE(bytes: Uint8Array): bigint {
  let out = 0n;
  for (let i = bytes.length - 1; i >= 0; i -= 1) {
    out = (out << 8n) | BigInt(bytes[i]);
  }
  return out;
}

function bigIntToBytesLE(n: bigint, len = 32): Uint8Array {
  const out = new Uint8Array(len);
  let v = mod(n);
  for (let i = 0; i < len; i += 1) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

// Elligator2 map to Curve25519 Montgomery u-coordinate (non-square Z = 2).
function elligator2ToU(rBytes: Uint8Array): Uint8Array {
  const r = mod(bytesToBigIntLE(rBytes.subarray(0, 32)) & ((1n << 255n) - 1n));
  const r2 = (r * r) % P;
  const denom = mod(1n + 2n * r2);
  if (denom === 0n) return bigIntToBytesLE(0n);
  const w = mod(-A * modInv(denom));
  const rhs = mod(w * (mod(w * w) + mod(A * w) + 1n));
  const u = isSquare(rhs) ? w : mod(-w - A);
  return bigIntToBytesLE(u);
}

function isAllZero(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.length; i += 1) acc |= bytes[i];
  return acc === 0;
}

function lenPrefixed(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + bytes.length);
  new DataView(out.buffer).setUint32(0, bytes.length, false);
  out.set(bytes, 4);
  return out;
}

export function deriveCPaceGenerator(
  password: string,
  sidBytes: Uint8Array,
  channelInfo: Uint8Array = new Uint8Array(0),
): Uint8Array {
  const nacl = getNacl();
  const dsi = enc.encode("CPace255-catdrop-v1");
  const prs = enc.encode(normalizePairingCode(password));
  const digest = nacl.hash(
    concatBytes(lenPrefixed(dsi), lenPrefixed(prs), lenPrefixed(sidBytes), lenPrefixed(channelInfo)),
  );
  return elligator2ToU(digest);
}

interface SessionKeys {
  isk: Uint8Array;
  confirmS: Uint8Array;
  confirmR: Uint8Array;
}

function deriveSessionKeys(
  nacl: ReturnType<typeof getNacl>,
  K: Uint8Array,
  sidBytes: Uint8Array,
  Ya: Uint8Array,
  Yb: Uint8Array,
): SessionKeys {
  const dsi = enc.encode("CPace255-catdrop-isk-v1");
  const isk = nacl
    .hash(concatBytes(lenPrefixed(dsi), lenPrefixed(sidBytes), lenPrefixed(K), lenPrefixed(Ya), lenPrefixed(Yb)))
    .subarray(0, 32);
  const confirmS = nacl.hash(concatBytes(enc.encode("confirm-sender:"), isk)).subarray(0, 32);
  const confirmR = nacl.hash(concatBytes(enc.encode("confirm-receiver:"), isk)).subarray(0, 32);
  return { isk, confirmS, confirmR };
}

export interface CPaceSenderState {
  publicMsg: Uint8Array;
  finish(Yb: Uint8Array | null | undefined, remoteConfirmR: Uint8Array | null | undefined): {
    isk: Uint8Array;
    confirmS: Uint8Array;
  } | null;
}

export function cpaceStartSender(
  password: string,
  sidBytes: Uint8Array,
  channelInfo: Uint8Array = new Uint8Array(0),
): CPaceSenderState {
  const nacl = getNacl();
  const G = deriveCPaceGenerator(password, sidBytes, channelInfo);
  const x = nacl.randomBytes(32);
  const Ya = nacl.scalarMult(x, G);
  if (isAllZero(Ya)) throw new Error("Degenerate PAKE generator");
  return {
    publicMsg: Ya,
    finish(Yb, remoteConfirmR) {
      if (!Yb || Yb.length !== 32 || isAllZero(Yb)) return null;
      const K = nacl.scalarMult(x, Yb);
      if (isAllZero(K)) return null;
      const keys = deriveSessionKeys(nacl, K, sidBytes, Ya, Yb);
      if (!remoteConfirmR || remoteConfirmR.length !== 32) return null;
      if (!nacl.verify(keys.confirmR, remoteConfirmR)) return null;
      return { isk: keys.isk, confirmS: keys.confirmS };
    },
  };
}

export interface CPaceReceiverState {
  publicMsg: Uint8Array;
  confirmR: Uint8Array;
  isk: Uint8Array;
  verifySender(remoteConfirmS: Uint8Array | null | undefined): boolean;
}

export function cpaceRespondReceiver(
  password: string,
  sidBytes: Uint8Array,
  Ya: Uint8Array | null | undefined,
  channelInfo: Uint8Array = new Uint8Array(0),
): CPaceReceiverState | null {
  const nacl = getNacl();
  if (!Ya || Ya.length !== 32 || isAllZero(Ya)) return null;
  const G = deriveCPaceGenerator(password, sidBytes, channelInfo);
  const y = nacl.randomBytes(32);
  const Yb = nacl.scalarMult(y, G);
  if (isAllZero(Yb)) return null;
  const K = nacl.scalarMult(y, Ya);
  if (isAllZero(K)) return null;
  const keys = deriveSessionKeys(nacl, K, sidBytes, Ya, Yb);
  return {
    publicMsg: Yb,
    confirmR: keys.confirmR,
    isk: keys.isk,
    verifySender(remoteConfirmS) {
      if (!remoteConfirmS || remoteConfirmS.length !== 32) return false;
      return nacl.verify(keys.confirmS, remoteConfirmS);
    },
  };
}

// 2048 short, distinct, easy-to-spell English words (~33 bits for 3 words).
export const WORDLIST: readonly string[] = [
  "able","acid","acorn","acre","adapt","added","admit","adopt","after","again",
  "agent","agree","ahead","aisle","alarm","alert","algae","alias","alike","alley",
  "allow","alloy","alone","along","aloud","alpha","alter","amber","amend","ample",
  "anger","angle","ankle","apart","apple","apply","apron","arch","area","arena",
  "argue","armor","aroma","array","aside","asked","aspen","asset","atom","attic",
  "audio","aunt","auto","avail","avoid","award","aware","axle","azure","badge",
  "bagel","bake","balm","bamboo","band","banjo","barge","bark","barn","barrel",
  "basic","basil","basin","basket","batch","baton","beach","beam","bean","bear",
  "beard","beat","beech","beef","beet","begin","being","bell","below","belt",
  "bench","berry","best","bike","birch","birth","bison","bite","blade","bland",
  "blank","blast","bleak","blend","bless","blimp","bliss","block","bloom","blown",
  "bluff","blunt","blush","boast","boat","body","bold","bond","bone","bonus",
  "book","boost","boot","booth","born","boss","both","bound","brace","braid",
  "brain","brand","brass","brave","bread","breed","brick","bride","brief","brine",
  "bring","brink","broad","broil","brook","broom","brown","brush","bubble","bucket",
  "build","bulb","bulge","bull","bump","bunch","bunk","burn","burst","bush",
  "busy","buyer","cabin","cable","cache","cactus","cadet","cafe","cake","calm",
  "camel","canal","candy","cane","canoe","cape","card","cargo","carol","cart",
  "carve","case","cast","catch","cause","cave","cell","chalk","champ","chant",
  "chart","chase","cheap","cheek","cheer","chef","chess","chew","chick","chief",
  "child","chill","chime","chin","chirp","choice","chord","chore","cider","cinch",
  "cite","civic","civil","claim","clamp","clap","clash","clasp","class","clay",
  "clean","clear","cleft","clerk","click","cliff","cling","clip","cloak","clock",
  "close","cloth","cloud","clown","club","clue","clump","coal","coast","coat",
  "cobra","code","coil","coin","color","colt","comb","come","comic","comma",
  "cone","cool","cope","copy","coral","core","cork","corn","cost","cough",
  "could","count","cover","coyote","cozy","crab","craft","cramp","crane","crank",
  "crate","crave","crawl","crazy","creak","cream","creed","creep","crest","crew",
  "crib","crook","crop","cross","crown","crumb","crush","crust","cubic","cupid",
  "cure","curl","curve","cycle","daisy","dart","dash","data","date","deal",
  "dean","dear","debug","debut","deck","decor","deep","deer","delay","delta",
  "demo","dense","dent","depth","derby","desk","dial","dice","diet","digit",
  "dime","dingy","disc","dish","dive","dizzy","dock","dodge","doll","dome",
  "donor","donut","dose","double","dough","down","dozen","draft","drain","drama",
  "drape","draw","dress","dried","drift","drill","drive","droid","drone","drop",
  "drum","dry","duck","duel","duet","duke","dull","dusk","dust","duty",
  "dwarf","eager","eagle","early","easel","east","easy","echo","edit","eight",
  "elbow","elder","elite","ember","empty","ended","enjoy","enter","entry","epic",
  "epoch","equal","erase","erect","erupt","essay","evade","event","every","exact",
  "excel","exert","exile","exit","extra","fable","face","faint","fairy","faith",
  "false","fancy","fang","farm","fault","fauna","favor","feast","fence","fern",
  "ferry","fetch","fiber","field","fiery","fifty","fight","file","film","finch",
  "find","fine","firm","first","fish","five","fjord","flag","flair","flake",
  "flank","flap","flare","flask","flat","flavor","flea","flick","flier","fling",
  "flint","float","flock","flood","flora","floss","flour","flow","fluke","flute",
  "foam","focal","foggy","foil","fold","fond","font","food","foot","forge",
  "fork","form","forum","found","fox","frame","free","fresh","fried","frog",
  "front","frost","frown","fruit","fudge","fuel","full","fund","funny","furry",
  "fuzzy","gain","gala","gale","gamma","gang","gap","garden","gate","gauge",
  "gaunt","gaze","geek","gems","gene","gentle","genus","getup","ghost","giddy",
  "gift","gild","ginger","given","glad","glade","glass","glaze","gleam","glide",
  "gloat","globe","glory","glove","glow","glue","glum","goat","gold","golf",
  "good","gorge","grace","grade","grain","gram","grand","grant","graph","grasp",
  "grass","grate","gray","graze","great","greet","grid","grill","grime","grind",
  "grip","grit","groan","grope","group","grove","grown","gruel","guard","guava",
  "guest","guide","guild","gulch","gulf","gull","gulp","gummy","gust","gusto",
  "habit","hair","hairy","half","halo","halt","halve","hand","hang","happy",
  "hard","hardy","harp","harsh","haste","hatch","haul","haunt","have","havoc",
  "hawk","hazel","head","heap","heard","heart","heavy","hedge","heed","heel",
  "heir","helix","hello","help","hemp","hence","herb","here","hero","heron",
  "hex","high","hike","hill","hind","hinge","hint","hippo","hiss","hive",
  "hoard","hobby","hold","hole","hollow","honey","honor","hood","hoof","hoop",
  "hope","horn","horse","host","hotel","hound","house","hover","howl","hub",
  "hulk","hull","human","humor","hump","humus","hunch","hunt","hurl","hurry",
  "hurt","husk","husky","hyena","hyper","icing","icon","ideal","idiom","idle",
  "idol","igloo","imbue","imp","imply","incur","index","indie","inert","info",
  "ingot","inlay","inlet","input","intro","ion","iron","irony","isle","issue",
  "item","ivory","ivy","jade","jaguar","jam","jar","java","jaw","jazz",
  "jeans","jersey","jest","jet","jiffy","jinx","join","joint","jolly","jolt",
  "joust","joy","juice","juicy","jumbo","junco","june","jungle","junk","jury",
  "just","karma","kayak","keel","keen","keep","kempt","kept","key","kick",
  "kiln","kind","king","kite","kitty","knack","knead","kneel","knelt","knife",
  "knit","knock","knoll","knot","koala","krill","label","labor","lack","ladle",
  "lager","lair","lamb","lamp","lance","lane","lapel","lapse","larch","lark",
  "laser","lasso","last","late","latex","lathe","laugh","launch","lava","lawn",
  "lazy","lead","leaf","leak","leaky","lean","leap","lease","leash","least",
  "leave","left","legal","leggy","lemur","lend","lens","less","lever","life",
  "lift","light","lily","limb","lime","limp","line","linen","liner","link",
  "lint","lion","lipid","list","lithe","live","liven","livid","llama","load",
  "loam","loamy","loan","lobby","lock","locus","lodge","lofty","logic","login",
  "logo","long","look","loom","loose","loot","lord","lore","lose","loss",
  "lost","lotus","lounge","love","lover","lowly","loyal","lucid","luck","lumen",
  "lump","lumpy","lunar","lunge","lurch","lure","lush","lynx","lyric","macaw",
  "macro","magic","magma","maid","main","maize","major","male","mall","malt",
  "mama","mambo","mango","mania","manor","maple","march","mare","marsh","mask",
  "mason","mass","match","mate","math","mauve","maxim","may","maybe","maze",
  "meadow","meal","mean","meat","medal","media","meek","meet","melon","melt",
  "mend","menu","meow","mercy","merit","merry","mesa","messy","metal","meter",
  "metro","midst","might","mild","milk","milky","mill","mime","mince","mind",
  "mine","miner","mint","minty","minus","mist","misty","mite","mitt","mixer",
  "moat","mocha","mock","mode","model","modem","molar","mold","moldy","mole",
  "money","monk","month","mood","moon","moose","mope","more","moss","mossy",
  "most","motif","motor","motto","mount","mourn","mouse","mouth","mover","movie",
  "mower","much","muff","mulch","mule","mural","murky","muse","mush","musk",
  "must","musty","mute","myrrh","myth","nacho","nail","naive","name","nanny",
  "napkin","narrow","nasal","natal","navel","navy","near","neck","need","needy",
  "neon","nerve","nest","net","newly","news","newsy","newt","nice","niche",
  "nick","niece","nine","ninja","ninth","nod","node","noise","noisy","none",
  "nook","noon","norm","nose","nosy","notch","noun","novel","nudge","null",
  "nurse","nutty","nylon","nymph","oasis","oat","oath","ocean","ochre","octal",
  "octet","off","offer","often","oiled","oily","okay","old","older","olive",
  "omega","omen","onion","onset","onto","ooze","opal","open","opera","orbit",
  "orca","order","organ","otter","ought","ounce","outer","outdo","oval","oven",
  "overt","owl","owner","oxide","pace","pack","pact","page","paid","pail",
  "pain","pair","pal","pale","palm","pan","panda","panel","pansy","pant",
  "papa","paper","park","parry","parse","party","pass","past","pasta","pasty",
  "patch","path","patio","patty","pause","pave","pawn","pay","peace","peach",
  "pear","pearl","peat","pecan","pedal","peek","peel","peg","pelt","pen",
  "penny","perch","peril","perk","perky","pest","petal","petty","phone","photo",
  "piano","pick","pie","piece","pier","pig","pike","pile","pilot","pinch",
  "pine","ping","pink","pinto","pipe","pique","pitch","pith","pivot","pixel",
  "pizza","place","plaid","plain","plane","plank","plant","play","plaza","plea",
  "plead","plied","plier","plod","plot","ploy","pluck","plug","plumb","plume",
  "plump","plunk","plush","poach","pocket","poem","poet","point","poise","polar",
  "pole","polka","poll","pomp","pond","pony","pop","poppy","porch","pore",
  "pose","posh","posit","post","pot","pouch","pound","pout","power","pram",
  "prank","pray","prep","press","prey","pride","prim","prime","prior","prism",
  "privy","prize","prod","promo","prone","proof","prop","prose","proud","prowl",
  "prune","pub","puck","puffy","pug","pull","pulpy","pulse","puma","pump",
  "punk","puny","pup","pupil","pure","purge","purse","pushy","putt","putty",
  "quack","quail","quake","qualm","quart","quasi","queen","query","queue","quick",
  "quiet","quill","quirk","quite","quiz","quote","race","rack","radar","radon",
  "raft","rage","raid","rain","rainy","raise","rally","ram","ramp","ranch",
  "range","rank","rant","rapid","rash","rasp","rate","rave","raven","raw",
  "rayon","reach","react","read","ready","reap","rear","rebel","recap","recto",
  "red","reed","reel","refer","refit","reign","relax","relay","relic","renew",
  "rent","repay","repel","rerun","reset","resin","retro","retry","reuse","revel",
  "rhino","rhyme","rib","rice","ride","rider","ridge","rifle","rift","rig",
  "right","rigor","rim","rind","ring","rinse","rip","ripe","rise","risk",
  "risky","rite","river","rivet","road","roam","roast","rob","robe","robot",
  "rock","rocky","rod","rogue","role","roll","roof","room","roomy","roost",
  "rope","rose","rosy","rotor","rough","round","rouse","rover","row","rowdy",
  "royal","ruby","ruddy","rug","rugby","ruler","rumba","rumor","rune","rung",
  "runny","runt","rush","rust","rusty","rut","sack","sad","safe","sage",
  "said","sail","saint","sale","salon","salsa","salty","salve","same","sand",
  "sane","sang","sank","sap","satin","sauce","saucy","save","savor","savoy",
  "savvy","say","scald","scale","scalp","scamp","scan","scant","scare","scarf",
  "scary","scene","scoff","scold","scoop","scope","scout","scowl","scrap","scrub",
  "scuba","sea","seal","seat","sedan","seed","seem","seen","seep","self",
  "semi","send","sense","sepal","serif","serum","serve","setup","seven","sever",
  "sew","shade","shady","shaft","shake","shale","shall","shank","shard","share",
  "shark","sharp","shawl","sheaf","shear","sheen","sheer","sheet","shelf","shift",
  "shine","shiny","ship","shirt","shock","shoe","shoot","shop","shore","shorn",
  "shout","shove","show","shown","shred","shrew","shrub","shuck","shunt","shut",
  "shy","sidle","siege","sieve","sift","sight","sigma","sign","silky","silly",
  "silt","silty","sine","sing","singe","sink","siren","sit","site","sixth",
  "sixty","size","skate","skier","skiff","skill","skin","skip","skirt","skit",
  "skunk","sky","slab","slack","slam","slang","slant","slash","slate","slaw",
  "sled","sleep","sleet","slept","slice","slide","slime","slimy","slink","slip",
  "sloe","slog","slope","slosh","slot","slow","slump","slung","slunk","slush",
  "smack","small","smart","smell","smelt","smile","smith","smock","smoke","smoky",
  "snafu","snag","snail","snake","snap","snare","snarl","sneer","sniff","snipe",
  "snore","snow","snowy","snug","soak","soapy","soar","sober","soda","sofa",
  "soft","softy","soil","solar","sold","sole","solo","solve","some","sonar",
  "song","sonic","soon","sooty","sorry","sort","soul","soup","soupy","sour",
  "sower","space","spade","span","spark","spate","spawn","spear","speck","speed",
  "spell","spent","spice","spicy","spied","spike","spiky","spill","spine","spiny",
  "spire","spite","split","spoil","spoke","spoof","spool","spoon","spore","spot",
  "spout","spray","spree","spume","spun","spunk","spur","spurt","squad","squat",
  "squid","stack","staff","stage","stain","stair","stake","stalk","stall","stamp",
  "stand","stark","start","stash","state","stay","stead","steak","steam","steed",
  "steel","steep","stem","step","stern","stew","stiff","still","stilt","stint",
  "stock","stoic","stoke","stomp","stone","stony","stood","stoop","stop","store",
  "storm","story","stout","stove","straw","stray","strip","stub","stuck","stud",
  "study","stump","stung","stunt","style","such","sudsy","sugar","suite","sulky",
  "sully","sum","sunny","super","surer","surge","sushi","swam","swamp","swap",
  "swarm","swath","sway","sweat","sweep","sweet","swell","swift","swill","swim",
  "swirl","swish","swoon","swoop","swore","sworn","swung","syrup","tab","tabby",
  "table","tacit","tack","tacky","taco","taffy","tag","tail","taken","taker",
  "tale","talk","tally","talon","tame","tamer","tango","tangy","tank","tape",
  "taper","tapir","tardy","tart","task","taste","tasty","tawny","tax","taxi",
  "teach","teal","team","tear","tech","teddy","teen","tell","temp","tempo",
  "ten","tenor","tense","tent","tenth","tepid","term","terra","test","testy",
  "text","thank","their","theme","there","these","thick","thigh","thin","think",
  "third","thorn","those","threw","throw","thrum","thud","thump","thyme","tiara",
  "tick","tidal","tide","tidy","tier","tiger","tight","tile","till","tilt",
  "time","timid","tin","tine","tinge","tip","tipsy","tire","title","toast",
  "today","toddy","toil","token","told","toll","tonal","tone","tongs","tool",
  "tooth","top","topaz","torch","torso","tort","toss","tote","totem","touch",
  "tour","towel","tower","town","trace","track","tract","trade","train","trait",
  "tram","trap","trawl","tray","tread","tree","trek","trend","trial","tribe",
  "trice","trick","trig","trim","trio","trip","troop","trope","trot","trove",
  "truce","truck","truly","trunk","truss","trust","truth","tub","tuba","tube",
  "tuft","tug","tulip","tulle","tune","tunic","turbo","turf","tutor","twang",
  "tweak","tweet","twice","twig","twine","twist","two","tying","ultra","umbra",
  "umpire","uncle","under","undid","undue","unfed","unify","union","unite","unlit",
  "unmet","unset","untie","unwed","unzip","upper","upset","urge","usage","used",
  "usher","using","usual","usurp","vague","vain","vale","valid","value","valve",
  "vane","vapor","vase","vast","vat","vaunt","veal","veer","veil","vein",
  "veldt","velvet","venue","verge","verse","verso","vest","vet","vex","vial",
  "vibe","vicar","vice","view","vigil","vigor","villa","vinyl","viola","viper",
  "virus","visit","visor","vista","vivid","vocal","vogue","voice","voila","volt",
  "vote","vowel","vying","wacky","wade","wager","wagon","waist","waive","wake",
  "walk","wall","wand","want","ward","warm","warp","wary","wash","waste",
  "watch","water","watt","waver","wavy","wax","waxy","weak","wean","wear",
  "weave","web","wedge","weedy","weep","weigh","weird","welch","well","welsh",
  "went","were","west","wet","whale","what","wheat","wheel","where","which",
  "whiff","while","whip","whirl","whisk","white","whole","whoop","whose","wick",
  "wide","widen","wider","width","wield","wife","wight","will","wilt","wince",
  "wind","windy","wine","wing","wipe","wire","wiry","wise","wisp","wispy",
  "wit","witty","woken","wolf","woman","wood","woody","wooer","word","work",
  "world","worm","worse","worst","worth","would","wow","wrack","wrap","wrest",
  "wring","wrist","write","wrote","wrung","yacht","yak","yard","yarn","yaw",
  "year","yearn","yeast","yell","yen","yet","yield","yoke","young","youth",
  "yucca","zeal","zebra","zero","zest","zinc","zip","zone",
];

export const CODE_WORD_COUNT = 2048;
const WORD_SET = new Set(WORDLIST.slice(0, CODE_WORD_COUNT));

export function generatePairingCode(preferredRegionId?: number, sortedRegionIds?: number[]): string {
  const nacl = getNacl();
  const pool = WORDLIST.slice(0, CODE_WORD_COUNT);
  const pickCode = (): string => {
    const rand = nacl.randomBytes(6);
    const pick = (offset: number): string => pool[((rand[offset] << 8) | rand[offset + 1]) % pool.length];
    return `${pick(0)}-${pick(2)}-${pick(4)}`;
  };
  if (preferredRegionId && sortedRegionIds?.length && sortedRegionIds.includes(preferredRegionId)) {
    for (let i = 0; i < 64; i += 1) {
      const candidate = pickCode();
      const digest = nacl.hash(enc.encode(`catdrop-pake-v1:rx:${candidate}`));
      const regionHash = digest[32] | (digest[33] << 8);
      if (sortedRegionIds[regionHash % sortedRegionIds.length] === preferredRegionId) return candidate;
    }
  }
  return pickCode();
}

export function normalizePairingCode(raw: unknown): string {
  return String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/[\s_]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "");
}

export function isPairingCode(raw: unknown): boolean {
  const norm = normalizePairingCode(raw);
  const parts = norm.split("-");
  return parts.length === 3 && parts.every((w) => WORD_SET.has(w));
}

export function derivePairingRendezvous(
  code: string,
  sortedRegionIds: number[],
): { regionId: number; rxKeyPair: KeyPair } {
  const nacl = getNacl();
  const norm = normalizePairingCode(code);
  const digest = nacl.hash(enc.encode(`catdrop-pake-v1:rx:${norm}`));
  const rxSecret = digest.slice(0, 32);
  // Clamp per RFC 7748 so the public key is canonical.
  rxSecret[0] &= 248;
  rxSecret[31] &= 127;
  rxSecret[31] |= 64;
  const rxPublic = nacl.scalarMult.base(rxSecret);
  const regionHash = digest[32] | (digest[33] << 8);
  const regionId = sortedRegionIds[regionHash % sortedRegionIds.length];
  return { regionId, rxKeyPair: { publicKey: rxPublic, secretKey: rxSecret } };
}
