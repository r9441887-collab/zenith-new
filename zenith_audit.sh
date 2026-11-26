#!/usr/bin/env bash
# zenith_audit.sh (v2) — read-only аудит репозитория Zenith целиком.
#
# Отличия от v1: обходит ВСЁ дерево (лексер/парсер/lower могут лежать не в src),
# сам делит файлы на фронт и кодоген, и отдельно проверяет, на каких целевых
# путях проставляется runtime class id (ООП) и обрабатывается N_SWITCH.
#
# Использование:
#   ./zenith_audit.sh /path/to/zenith        # корень РЕПОЗИТОРИЯ (там, где .git)
#   ./zenith_audit.sh .                      # текущий каталог
# Ничего не пишет на диск.

set -u
ROOT="${1:-.}"
cd "$ROOT" 2>/dev/null || { echo "нет каталога: $ROOT"; exit 1; }

hr()  { printf '\n\033[1m=== %s ===\033[0m\n' "$1"; }
sub() { printf '\033[1m-- %s\033[0m\n' "$1"; }

ALL=$(find . -name '*.z' -not -path './.git/*' 2>/dev/null | sort)
[ -z "$ALL" ] && { echo "в $PWD нет *.z"; exit 1; }
NALL=$(echo "$ALL" | wc -l | tr -d ' ')

# кодоген = файл реально эмитит байты (emit* или пишет в cgCode)
BACK=$(grep -rlE 'emit8\(|emit32\(|cgCodeLen|cgResolveFixups' $ALL 2>/dev/null | sort)
FRONT=$(comm -23 <(echo "$ALL" | sort) <(echo "$BACK" | sort))

printf 'корень: %s\nфайлов .z: %s | кодоген (emit8): %s | фронт/прочее: %s\n' \
    "$PWD" "$NALL" "$(echo "$BACK" | grep -c .)" "$(echo "$FRONT" | grep -c .)"

# ================================================================== 0
hr "0. Раскладка"
find . -name '*.z' -not -path './.git/*' 2>/dev/null \
  | sed 's#^\./##' | awk -F/ '{d=$0; sub(/\/[^\/]*$/,"",d); if(d==$0)d="."; c[d]++} END{for(k in c) printf "  %-32s %s\n", k, c[k]}' | sort
echo
sub "где лексер / парсер / lowering"
for f in $(echo "$FRONT"); do
    b=$(basename "$f")
    hit=$(grep -cE 'func +(lex|parse|p_[a-z]+|lower|desugar|fold|resolve)' "$f" 2>/dev/null)
    [ "${hit:-0}" -gt 0 ] && printf '  %-44s совпадений: %s\n' "${f#./}" "$hit"
done
ls -1 lower.z */lower.z 2>/dev/null | sed 's/^/  найдено: /'

# ================================================================== 1
hr "1. Узлы IR: обрабатывает ли их хоть один кодоген"
printf '  %-22s %-7s %-9s %s\n' "тег" "всего" "кодоген" "файлы кодогена"
TAGS=$(grep -rhoE '\b(N|TK)_[A-Z][A-Z0-9_]+' $ALL 2>/dev/null | sort -u)
for t in $TAGS; do
    tot=$(grep -rhoF "$t" $ALL 2>/dev/null | wc -l | tr -d ' ')
    cg=0; where=""
    for f in $BACK; do
        n=$(grep -cF "$t" "$f" 2>/dev/null)
        if [ "${n:-0}" -gt 0 ]; then cg=$((cg+1)); where="$where $(basename "$f" .z)"; fi
    done
    flag=""
    [ "$cg" -eq 0 ] && flag="   <== только фронт, ни один бэкенд не видит"
    printf '  %-22s %-7s %-9s %s%s\n' "$t" "$tot" "$cg" "$where" "$flag"
done

# ================================================================== 2
hr "2. Что использует САМ компилятор (реальные объявления, не комментарии)"
probe() {
    n=$(grep -rnE "$2" $ALL 2>/dev/null | grep -vE ':[0-9]+:[[:space:]]*#' | wc -l | tr -d ' ')
    printf '  %-36s %s\n' "$1" "$n"
}
probe "class (объявление)"              '^[[:space:]]*class[[:space:]]'
probe "struct (объявление)"             '^[[:space:]]*struct[[:space:]]'
probe "switch (объявление)"             '^[[:space:]]*switch[[:space:]]'
probe "new T (создание объекта)"        '[^[:alnum:]_]new[[:space:]]+[A-Za-z_]'
probe "метод A.b(...) / A:b(...)"       '^[[:space:]]*func[[:space:]]+[A-Za-z_][A-Za-z0-9_]*[.:][A-Za-z_]'
probe "self в параметрах"               '^[[:space:]]*func[[:space:]].*self'
probe "use (модули)"                    '^[[:space:]]*use[[:space:]]'
probe "for i = a, b (сахар)"            '^[[:space:]]*for[[:space:]]+[A-Za-z_]'

# ================================================================== 3
hr "3. ООП-путь: где живёт class id и кто его проставляет"
sub "функции/таблицы"
grep -rnE 'cgClassId(Find|Put|Add)|classIDs|class id' $ALL 2>/dev/null \
    | sed 's#^\./##' | sed 's/^/  /' | head -25
echo
sub "вызовы cgClassIdFind (штамп) — по файлам"
grep -rn 'cgClassIdFind' $ALL 2>/dev/null \
    | sed 's#^\./##' | awk -F: '{print $1}' | sort | uniq -c | sed 's/^/  /'
echo
sub "глобальные инициализаторы: общий путь vs свои копии в бэкендах"
for pat in 'cgEmitGlobalInit' 'GlobalInit' 'H_GLOBALS'; do
    printf '  %-18s ' "$pat"
    grep -rl "$pat" $ALL 2>/dev/null | xargs -r -n1 basename | sort -u | tr '\n' ' '
    printf '\n'
done
echo
sub 'свои копии инициализации (entry-функции бэкендов)'
grep -rnE 'func +cg(A64|X8632|Real16|Bios|Elf)\w*[Ee]ntry' $ALL 2>/dev/null \
    | sed 's#^\./##' | sed 's/^/  /'
echo
echo "  ВАЖНО: если в entry-функции бэкенда есть цикл по H_GLOBALS, но НЕТ"
echo "  cgClassIdFind — на этой цели class id не проставляется."

# ================================================================== 4
hr "4. Фиксированные лимиты (молчаливые переполнения)"
grep -rnoE '\[[0-9]+\](int|float|string|bool)' $ALL 2>/dev/null \
    | sed 's#^\./##' | sort -u | head -40
echo "--- именованные константы ---"
grep -rhoE '\b(CG|X32|R16|A64)_[A-Z0-9_]{2,}\b' $ALL 2>/dev/null | sort | uniq -c | sort -rn | head -20
echo "--- паттерн 'запись под guard без else' ---"
grep -rn -B1 -E '^\s*(if|while) .*(<|<=) *(CG_|[A-Z][A-Z0-9_]*MAX|[0-9]{2,})' $ALL 2>/dev/null \
    | grep -cE 'Push|Pos\[|Stack\[' | sed 's/^/  кандидатов: /'

# ================================================================== 5
hr "5. Даты: фичи vs цели (git)"
if git rev-parse --git-dir >/dev/null 2>&1; then
    sub "когда добавлены файлы .z"
    git log --diff-filter=A --date=short --format='  ADD    %ad  %s' -- '*.z' 2>/dev/null | tail -30
    sub "когда появился class в парсере"
    git log -S'class' --date=short --format='  CLASS  %ad  %s' -- '*.z' 2>/dev/null | tail -8
    sub "когда появился N_SWITCH"
    git log -S'N_SWITCH' --date=short --format='  SW     %ad  %s' -- '*.z' 2>/dev/null | tail -8
    sub "когда появился class id"
    git log -S'ClassId' --date=short --format='  CID    %ad  %s' -- '*.z' 2>/dev/null | tail -8
    sub "объём истории по файлам кодогена"
    for f in $BACK; do
        printf '  %-30s коммитов: %s\n' "${f#./}" "$(git log --oneline -- "$f" 2>/dev/null | wc -l | tr -d ' ')"
    done
else
    echo "  не git-репозиторий (запусти из корня, где .git)"
fi

# ================================================================== 6
hr "6. Следы порта с C++ (объясняет if/else вместо switch)"
c=$(grep -rhoE '[A-Za-z_]+\.(cpp|h):[0-9]+' $ALL 2>/dev/null | wc -l | tr -d ' ')
echo "  ссылок вида file.cpp:NNN -> $c"
grep -rhoE '[A-Za-z_]+\.(cpp|h):[0-9]+' $ALL 2>/dev/null \
    | cut -d: -f1 | sort | uniq -c | sort -rn | head -10 | sed 's/^/  /'

printf '\nготово.\n'
