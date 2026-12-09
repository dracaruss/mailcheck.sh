#!/bin/bash
# Batch wrapper around mailcheck.sh - does NOT modify it
# usage: ./mailcheck_batch.sh domains.txt

list="${1:-domains.txt}"
[ -f "$list" ] || { echo "usage: ./mailcheck_batch.sh <domains.txt>"; exit 1; }

G=$'\e[1;32m'; Rd=$'\e[1;31m'; Y=$'\e[1;33m'; DIM=$'\e[2m'; BL=$'\e[1;38;5;123m'; O=$'\e[1;37m'; R=$'\e[0m'
strip() { sed -r 's/\x1b\[[0-9;]*m//g'; }

rule() {
  local label="$1"
  local anchor="${2:-53}"       # column to center the label over (DNSSEC)
  local text=" $label "
  local len=${#text}
  local side=$(( anchor - len/2 ))
  [ "$side" -lt 0 ] && side=0
  local pad=$(printf '─%.0s' $(seq 1 $side))
  local full=$(printf '─%.0s' $(seq 1 $(( side*2 + len )) ))
  printf "${BL}%s${R}\n" "$full"
  printf "${BL}%s%s%s${R}\n" "$pad" "$text" "$pad"
  printf "${BL}%s${R}\n" "$full"
}

declare -A RES
domains=()

for d in $(grep -vE '^\s*#|^\s*$' "$list"); do
  domains+=("$d")
  raw=$(./mailcheck.sh "$d")   # keep colors
  echo "$raw"
  echo
  out=$(echo "$raw" | strip)   # colorless copy for parsing only

  echo "$out" | grep -q "SPF:.*present" && \
    { echo "$out" | grep -q '\-all'  && RES[$d,spf]=P || RES[$d,spf]=W; } || RES[$d,spf]=F
  echo "$out" | grep -q "DMARC:.*present" && \
    { echo "$out" | grep -q 'p=reject\|p=quarantine' && RES[$d,dmarc]=P || RES[$d,dmarc]=W; } || RES[$d,dmarc]=F
  echo "$out" | grep -q "FOUND:" && RES[$d,dkim]=P || RES[$d,dkim]=F
  echo "$out" | grep -q "DNSSEC:.*signed and validating" && RES[$d,dnssec]=P || RES[$d,dnssec]=F
  echo "$out" | grep "^CAA:" | grep -q "none" && RES[$d,caa]=F || RES[$d,caa]=P
  echo "$out" | grep -q "MTA-STS: present" && RES[$d,mta]=P || RES[$d,mta]=F
  echo "$out" | grep -q "TLS-RPT: present" && RES[$d,tls]=P || RES[$d,tls]=F
  echo "$out" | grep -q "VULNERABLE" && RES[$d,axfr]=F || RES[$d,axfr]=P
done

cell() { case "$1" in P) echo "${G}PASS${R}";; W) echo "${Y}WEAK${R}";; F) echo "${Rd}FAIL${R}";; *) echo "  - ";; esac; }

echo
rule "SUMMARY"
printf "${O}%-28s %-6s %-6s %-6s %-7s %-6s %-6s %-6s %-6s${R}\n" "DOMAIN" "SPF" "DMARC" "DKIM" "DNSSEC" "CAA" "MTA" "TLS" "AXFR"
for d in "${domains[@]}"; do
  printf "%-28s %b   %b   %b   %b    %b   %b   %b   %b\n" "$d" \
    "$(cell ${RES[$d,spf]})" "$(cell ${RES[$d,dmarc]})" "$(cell ${RES[$d,dkim]})" \
    "$(cell ${RES[$d,dnssec]})" "$(cell ${RES[$d,caa]})" "$(cell ${RES[$d,mta]})" \
    "$(cell ${RES[$d,tls]})" "$(cell ${RES[$d,axfr]})"
done
