#!/bin/bash
# Claude Code status line for hitch contexts. Reads the status line JSON on
# stdin, prints one line.
#
# Segments, left to right:
#   hitch context │ dir · branch │ model effort │ advisor │ context window │ turns │ prompt cache │ rate limits or cost
#
# On a narrow terminal the least important segments are dropped, in this
# order: turns, prompt cache, branch, dir, model and advisor.
#
# Needs jq and git; uses rg, if installed, to search the transcript faster.
# Runs under bash 3.2 (macOS) and bash 5 (Linux); avoid 4+-only features.

# The jq eval below assigns the input variables, out of shellcheck's sight.
# shellcheck disable=SC2154

input=$(cat)

# C locale: printf reads "42.3" the same under any user locale, and vis_width
# counts characters itself instead of relying on the locale.
export LC_ALL=C

# Thresholds at which a segment turns yellow, then red.
CTX_WARN=40     CTX_HOT=75     # percent of the auto-compact window (see ctx_seg)
RL_WARN=60      RL_HOT=85      # percent of a rate-limit window
COST_WARN=5     COST_HOT=20    # dollars
CACHE_WARN=600  CACHE_HOT=180  # seconds until the prompt cache goes cold
BRANCH_MAX=32                  # longer branch names are cut short with "…"

# One jq call extracts every field and type-checks it at the boundary: strings
# lose embedded newlines, and anything that is not the expected type becomes
# "". @sh quotes every value, so the eval only ever assigns these variables.
# jq also supplies the clock and the weekday of the 7-day reset, which keeps
# date(1) and its BSD/GNU differences out of the script.
eval "$(jq -r '
  def str: if type == "string" then gsub("[\n\r]"; " ") else "" end;
  def num: if type == "number" then . else "" end;
  @sh "now=\(now | floor)",
  @sh "cwd=\(.workspace.current_dir // .cwd | str)",
  @sh "model=\(.model.display_name | str)",
  @sh "model_id=\(.model.id | str)",
  @sh "effort=\(.effort.level | str)",
  @sh "used_pct=\(.context_window.used_percentage | num)",
  @sh "total_in=\(.context_window.total_input_tokens | num)",
  @sh "total_out=\(.context_window.total_output_tokens | num)",
  @sh "transcript=\(.transcript_path | str)",
  @sh "pc_warm=\(.prompt_cache.warm | if type == "boolean" then tostring else "" end)",
  @sh "pc_expires=\(.prompt_cache.expires_at | num)",
  @sh "pc_ttl=\(.prompt_cache.ttl | if type == "string" and test("^[0-9]+[hm]$") then . else "" end)",
  @sh "five_hour_pct=\(.rate_limits.five_hour.used_percentage | num)",
  @sh "five_hour_reset=\(.rate_limits.five_hour.resets_at | num)",
  @sh "seven_day_pct=\(.rate_limits.seven_day.used_percentage | num)",
  @sh "seven_day_reset=\(.rate_limits.seven_day.resets_at | num)",
  @sh "seven_day_dow=\(.rate_limits.seven_day.resets_at | if type == "number" then strflocaltime("%a") | ascii_downcase else "" end)",
  @sh "cost_usd=\(.cost.total_cost_usd | num)"' <<<"$input" 2>/dev/null)"

if [ -z "$NO_COLOR" ]; then
  RESET=$'\033[0m'
  DIM=$'\033[2m'
  CYAN=$'\033[38;5;38m'
  GREEN=$'\033[38;5;42m'
  YELLOW=$'\033[38;5;214m'
  RED=$'\033[38;5;203m'
  PURPLE=$'\033[38;5;141m'
  MAGENTA=$'\033[38;5;177m'
  GREY=$'\033[38;5;245m'
  BLUE=$'\033[38;5;110m'
else
  RESET="" DIM="" CYAN="" GREEN="" YELLOW="" RED="" PURPLE="" MAGENTA="" GREY="" BLUE=""
fi

SEP="${DIM}│${RESET}"
DOT="${DIM}·${RESET}"

# truthy VALUE → succeeds for the values Claude Code reads as true.
truthy() {
  case "$1" in 1|[Tt][Rr][Uu][Ee]|[Yy][Ee][Ss]|[Oo][Nn]) return 0 ;; esac
  return 1
}

# on_bedrock → succeeds when this session runs on Bedrock. The model id is a
# fallback in case the setting's environment doesn't reach this script.
on_bedrock() {
  truthy "$CLAUDE_CODE_USE_BEDROCK" && return 0
  case "$model_id" in arn:aws:bedrock:*|*anthropic.claude-*) return 0 ;; esac
  return 1
}

# per_token_billing → succeeds when the session is billed per token rather
# than through a claude.ai subscription.
per_token_billing() {
  on_bedrock || truthy "$CLAUDE_CODE_USE_VERTEX" || truthy "$CLAUDE_CODE_USE_FOUNDRY" ||
    [ -n "$ANTHROPIC_API_KEY" ]
}

# pct_color VALUE WARN HOT → color escape for VALUE against the two thresholds.
pct_color() {
  local p=${1%.*}
  if   [ "$p" -ge "$3" ] 2>/dev/null; then printf '%s' "$RED"
  elif [ "$p" -ge "$2" ] 2>/dev/null; then printf '%s' "$YELLOW"
  else printf '%s' "$GREEN"
  fi
}

# progress_bar PCT → seven-cell bar, PCT already an integer.
progress_bar() {
  local filled=$(( ($1 * 7 + 50) / 100 )) bar="" i
  [ "$filled" -gt 7 ] && filled=7
  for ((i=0; i<filled; i++));     do bar+="▓"; done
  for ((i=filled; i<7; i++));     do bar+="░"; done
  printf '%s' "$bar"
}

# short_dir PATH → last two path components.
short_dir() {
  case "$1" in
    /*/*) local parent=${1%/*}; printf '%s/%s' "${parent##*/}" "${1##*/}" ;;
    *)    printf '%s' "$1" ;;
  esac
}

# git_branch DIR → "⎇ main", cut to BRANCH_MAX bytes; on a detached HEAD, the
# short commit hash in yellow. Nothing outside a repository.
git_branch() {
  local b
  if b=$(git -C "$1" --no-optional-locks symbolic-ref --short -q HEAD 2>/dev/null); then
    if [ "${#b}" -gt "$BRANCH_MAX" ]; then
      b=${b:0:BRANCH_MAX-1}
      # The cut is by bytes: drop a trailing multibyte character it may have split.
      case "$b" in *[$'\x80'-$'\xff']) b=${b%[$'\xc0'-$'\xff']*} ;; esac
      b+="…"
    fi
    printf '%s' "${GREEN}⎇ ${b}${RESET}"
  elif b=$(git -C "$1" --no-optional-locks rev-parse --short HEAD 2>/dev/null); then
    printf '%s' "${YELLOW}⎇ ${b}${RESET}"
  fi
}

# fmt_dur SECONDS → "now" | "<1m" | "42m" | "4h32m", rounded down.
fmt_dur() {
  local s=$1
  if   [ "$s" -le 0 ];    then printf 'now'
  elif [ "$s" -lt 60 ];   then printf '<1m'
  elif [ "$s" -lt 3600 ]; then printf '%dm' $(( s / 60 ))
  else                         printf '%dh%02dm' $(( s / 3600 )) $(( s % 3600 / 60 ))
  fi
}

# fmt_reset EPOCH [WEEKDAY] → time left until EPOCH; WEEKDAY instead when it
# is given and EPOCH is a day or more away. A bare weekday under a day away
# would read as a week from now.
fmt_reset() {
  local left=$(( ${1%.*} - now ))
  if [ -n "$2" ] && [ "$left" -ge 86400 ]; then printf '%s' "$2"
  else fmt_dur "$left"
  fi
}

# rl_seg LABEL PCT [WHEN] → "5h 33%→4h32m".
rl_seg() {
  local p
  p=$(printf '%.0f' "$2")
  printf '%s' "${GREY}$1${RESET} $(pct_color "$p" "$RL_WARN" "$RL_HOT")${p}%${RESET}${3:+${DIM}→$3${RESET}}"
}

# ctx_seg USED_PCT TOTAL_IN TOTAL_OUT → "▓░░░░░░ 13% (78.4k)". Since Claude
# Code 2.1.336, USED_PCT is measured against the auto-compact window (the
# model's window with auto-compact off), so a full bar means auto-compact is
# about to run. The count in
# parentheses is the current context: the last request's input plus its output.
ctx_seg() {
  local p seg combined tenths
  p=$(printf '%.0f' "$1")
  seg="$(pct_color "$p" "$CTX_WARN" "$CTX_HOT")$(progress_bar "$p") ${p}%${RESET}"
  if [ -n "$2" ] && [ -n "$3" ]; then
    combined=$(( ${2%.*} + ${3%.*} ))
    if [ "$combined" -ge 1000 ]; then
      tenths=$(( (combined + 50) / 100 ))
      seg+=" ${GREY}($(( tenths / 10 )).$(( tenths % 10 ))k)${RESET}"
    else
      seg+=" ${GREY}(${combined})${RESET}"
    fi
  fi
  printf '%s' "$seg"
}

# transcript_lines TEXT TRANSCRIPT → the transcript's lines that contain
# TEXT, nothing if there is no transcript. The search narrows the file to
# candidate lines before jq parses them; on a 24 MB transcript rg takes ~15 ms
# where macOS grep takes ~200 ms. TEXT assumes compact JSON, which is how
# Claude Code writes the file.
transcript_lines() {
  [ -f "$2" ] || return
  if command -v rg >/dev/null 2>&1; then
    rg --no-config -aF -- "$1" "$2" 2>/dev/null
  else
    grep -F -- "$1" "$2" 2>/dev/null
  fi
}

# turn_count TRANSCRIPT → number of prompts you typed, or "" for none.
# Claude Code tags each entry you type with origin.kind "human". Task
# notifications, ! commands and their output, slash commands and compact
# summaries are user entries too, but untagged. origin is undocumented: if it
# goes away this segment disappears rather than showing a wrong count.
turn_count() {
  local n
  n=$(transcript_lines '"kind":"human"' "$1" | jq -n '
    [inputs | select(.type == "user"
                     and .origin.kind == "human"
                     and (.isSidechain // false | not)
                     and (.isMeta // false | not))] | length' 2>/dev/null)
  [ "${n:-0}" != 0 ] && printf '%s' "$n"
}

# advisor_model TRANSCRIPT → the advisor's model, such as "Fable 5.2", while
# it's on, or "" for none. The status line JSON has no advisor field (Claude
# Code 2.1.348). Instead, when it next sends a request after the advisor was
# turned on or off, or after a resume, Claude Code records an advisor_tool
# attachment in the transcript, and the latest one holds. Like origin, it is
# undocumented: if it goes away this segment disappears. The model id loses
# its control characters, then claude-<family>-<major>[-<minor>][-<date>]
# reads "<Family> <major>.<minor>".
advisor_model() {
  transcript_lines '"type":"advisor_tool"' "$1" | jq -rn '
    [inputs | select(.attachment.type? == "advisor_tool")] | .[-1] // empty | .attachment
    | select(.available == true) | .model | strings | gsub("[[:cntrl:]]"; "")
    | (capture("^claude-(?<family>[a-z]+)-(?<major>[0-9]+)(-(?<minor>[0-9]{1,2}))?(-[0-9]{8})?$")
       | (.family[:1] | ascii_upcase) + .family[1:] + " " + .major
         + (if .minor then "." + .minor else "" end))
      // .' 2>/dev/null
}

# cache_seg WARM EXPIRES_AT TTL → "● 25m" while warm, "○" once cold.
# EXPIRES_AT is epoch seconds, TTL is "5m" or "1h". The dot turns yellow under
# CACHE_WARN and red under CACHE_HOT seconds left, capped at half and a fifth
# of the TTL so a 5m cache isn't yellow from the start. Claude Code re-runs the
# script when the cache expires; in between, the countdown only advances on
# statusLine.refreshInterval, hence "<1m" rather than seconds.
cache_seg() {
  local warm=$1 expires=${2%.*} ttl=300 left=0 warn=$CACHE_WARN hot=$CACHE_HOT color=$GREEN
  case "$3" in
    *h) ttl=$(( ${3%h} * 3600 )) ;;
    *m) ttl=$(( ${3%m} * 60 )) ;;
  esac
  if [ "$warm" = "true" ] && [ -n "$expires" ]; then
    left=$(( expires - now ))
    [ "$left" -gt "$ttl" ] && left=$ttl
  fi
  if [ "$left" -le 0 ]; then
    printf '%s' "${DIM}○${RESET}"
    return
  fi
  [ "$warn" -gt $(( ttl / 2 )) ] && warn=$(( ttl / 2 ))
  [ "$hot" -gt $(( ttl / 5 )) ] && hot=$(( ttl / 5 ))
  if   [ "$left" -le "$hot" ];  then color=$RED
  elif [ "$left" -le "$warn" ]; then color=$YELLOW
  fi
  printf '%s' "${color}●${RESET} ${DIM}$(fmt_dur "$left")${RESET}"
}

# vis_width TEXT → sets REPLY to TEXT's width in columns: escape sequences
# removed, then one column per character (UTF-8 continuation bytes don't
# count). Every glyph this script prints is one column wide.
vis_width() {
  local s=$1 rest
  while [[ $s == *$'\033['* ]]; do
    rest=${s#*$'\033['}
    s=${s%%$'\033['*}${rest#*m}
  done
  s=${s//[$'\x80'-$'\xbf']/}
  REPLY=${#s}
}

# Segments are collected first and laid out last, so the layout can drop the
# least important ones on a narrow terminal. seg PRIORITY SEPARATOR TEXT:
# priority 0 always shows, and higher numbers are dropped first.
n=0
seg() {
  prio[n]=$1; sep[n]=$2; text[n]=$3
  n=$(( n + 1 ))
}

# render MAX → sets line to the segments of priority MAX or lower, each after
# its separator unless it comes first.
render() {
  local i
  line=""
  for (( i = 0; i < n; i++ )); do
    [ "${prio[i]}" -le "$1" ] && line+="${line:+ ${sep[i]} }${text[i]}"
  done
}

# Context: the hitch context this session runs in, from HITCH_CONTEXT, which
# hitch sets, and "+bedrock" when the session runs on Bedrock. Without hitch,
# only "bedrock", or nothing.
label=$HITCH_CONTEXT
on_bedrock && label="${label:+$label+}bedrock"
[ -n "$label" ] && seg 0 "" "${MAGENTA}${label}${RESET}"

if [ -n "$cwd" ]; then
  seg 2 "$SEP" "${CYAN}$(short_dir "$cwd")${RESET}"
  branch=$(git_branch "$cwd")
  [ -n "$branch" ] && seg 3 "$DOT" "$branch"
fi

[ -n "$model" ] && seg 1 "$SEP" "${BLUE}✦ ${model}${RESET}${effort:+ ${GREY}${effort}${RESET}}"

# The advisor's model, only while it's on.
advisor=$(advisor_model "$transcript")
[ -n "$advisor" ] && seg 1 "$SEP" "${GREY}advisor${RESET} ${BLUE}${advisor}${RESET}"

[ -n "$used_pct" ] && seg 0 "$SEP" "$(ctx_seg "$used_pct" "$total_in" "$total_out")"

turns=$(turn_count "$transcript")
[ -n "$turns" ] && seg 5 "$SEP" "${PURPLE}↻ ${turns}${RESET}"

[ -n "$pc_warm" ] && seg 4 "$SEP" "$(cache_seg "$pc_warm" "$pc_expires" "$pc_ttl")"

# Claude.ai subscriber rate limits, which arrive with the first API response.
# Cost only on per-token billing: it is present for subscribers too, priced at
# list rates, and would otherwise show until the rate limits arrive.
if [ -n "$five_hour_pct" ] || [ -n "$seven_day_pct" ]; then
  rl=""
  [ -n "$five_hour_pct" ] &&
    rl=$(rl_seg 5h "$five_hour_pct" "${five_hour_reset:+$(fmt_reset "$five_hour_reset")}")
  if [ -n "$seven_day_pct" ]; then
    s=$(rl_seg 7d "$seven_day_pct" "${seven_day_reset:+$(fmt_reset "$seven_day_reset" "$seven_day_dow")}")
    rl="${rl:+$rl ${DOT} }$s"
  fi
  seg 0 "$SEP" "$rl"
elif [ -n "$cost_usd" ] && per_token_billing; then
  seg 0 "$SEP" "$(pct_color "$cost_usd" "$COST_WARN" "$COST_HOT")\$$(printf '%.2f' "$cost_usd")${RESET}"
fi

# Claude Code asks for a line at least four columns narrower than the terminal.
render 5
if [ "${COLUMNS:-0}" -gt 4 ] 2>/dev/null; then
  max=5
  while vis_width "$line"; [ "$REPLY" -gt $(( COLUMNS - 4 )) ] && [ "$max" -gt 0 ]; do
    max=$(( max - 1 ))
    render "$max"
  done
fi

printf '%s' "$line"
