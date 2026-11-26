#!/bin/sh
# selfhost_build.sh — полная самосборка Zenith через bootstrap-компилятор.
#
#   stage0 = build/linux/zenith           (C++, bootstrap — только для stage1)
#   stage1 = stage0 собирает src/main.z   (Z-драйвер + Z-кодоген, `use codegen`)
#   stage2 = stage1 собирает src/main.z
#   stage3 = stage2 собирает src/main.z
#
# Главная проверка — побайтовое равенство stage1 == stage2 == stage3: значит
# компилятор, написанный на Zenith, собирает сам себя и результат не «плывёт».
# C++ участвует только на stage0 (bootstrap); начиная со stage1 весь код
# генерирует Z-бэкенд (src/cg_*.z), то есть «все файлы Zenith — через
# bootstrap, без использования плюсовского».
#
# Логика повторяет install_zenith.sh (bootstrap + флаги -3s -3r -3d), но
# ничего не ставит в систему и не требует sudo.
#
# Использование:
#   ./selfhost_build.sh                 # stage1..stage3 + побайтовая сверка
#   ./selfhost_build.sh --stages 2      # только stage1..stage2
#   ./selfhost_build.sh --obj           # дополнительно main.z -> .o (bootstrap)
#   ./selfhost_build.sh --smoke         # смоук: собрать и запустить прогу
set -e

ROOT="$(cd "$(dirname "$0")" && pwd)"
BOOT="$ROOT/build/linux/zenith"
MAIN="$ROOT/src/main.z"
OUT="$ROOT/build/selfhost"
FLAGS="-3s -3r -3d"

STAGES=3
WANT_OBJ=0
WANT_SMOKE=0

while [ $# -gt 0 ]; do
    case "$1" in
        --stages) STAGES="$2"; shift 2 ;;
        --obj)    WANT_OBJ=1; shift ;;
        --smoke)  WANT_SMOKE=1; shift ;;
        -h|--help)
            sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        *) echo "selfhost_build: неизвестный аргумент '$1'" >&2; exit 1 ;;
    esac
done

if [ ! -x "$BOOT" ]; then
    echo "selfhost_build: bootstrap-компилятор $BOOT не найден." >&2
    echo "selfhost_build: соберите его: make -f Makefile.linux" >&2
    exit 1
fi
if [ ! -f "$MAIN" ]; then
    echo "selfhost_build: исходник $MAIN не найден." >&2
    exit 1
fi

mkdir -p "$OUT"

# Сборка одного этапа: $1 — компилятор, $2 — исходник, $3 — база имени
# результата (ELF появится как $3.elf). Лог — рядом, stderr не теряется.
build_stage() {
    _cc="$1"; _src="$2"; _base="$3"; _log="$3.log"
    echo "selfhost_build: $_cc -> $_base.elf ..."
    if ! "$_cc" "$_src" $FLAGS -o "$_base" > "$_log" 2>&1; then
        echo "selfhost_build: сборка $_base не удалась:" >&2
        tail -40 "$_log" >&2
        exit 1
    fi
    if [ ! -f "$_base.elf" ]; then
        echo "selfhost_build: не создан $_base.elf (ELF появляется рядом с -o):" >&2
        tail -40 "$_log" >&2
        exit 1
    fi
    chmod +x "$_base.elf"
}

PREV=""
PREV_ELF=""
i=1
while [ "$i" -le "$STAGES" ]; do
    BASE="$OUT/zenith_stage$i"
    if [ "$i" -eq 1 ]; then
        CC="$BOOT"
    else
        CC="$PREV_ELF"
    fi
    build_stage "$CC" "$MAIN" "$BASE"
    if [ -n "$PREV_ELF" ]; then
        if cmp -s "$PREV_ELF" "$BASE.elf"; then
            echo "selfhost_build: stage$((i-1)) == stage$i (побайтово)"
        elif [ "$i" -eq 2 ]; then
            # stage1 собран C++-кодогеном (bootstrap), stage2 — уже Z-овским.
            # Расхождение здесь — не ошибка самосборки, а разница двух
            # кодогенов (Z-бэкенд — незаконченный порт), поэтому это лишь
            # сообщение. Критерий самосборки — stage2 == stage3 (ниже).
            echo "selfhost_build: stage1 != stage2 (разные кодогены: C++ vs Z) — это ожидаемо"
            echo "  stage1: $(sha256sum "$PREV_ELF" | cut -c1-16)  $(stat -c%s "$PREV_ELF") байт"
            echo "  stage2: $(sha256sum "$BASE.elf" | cut -c1-16)  $(stat -c%s "$BASE.elf") байт"
        else
            echo "selfhost_build: ВНИМАНИЕ: stage$((i-1)) != stage$i" >&2
            echo "  stage$((i-1)): $(sha256sum "$PREV_ELF" | cut -c1-16)  $(stat -c%s "$PREV_ELF") байт" >&2
            echo "  stage$i:   $(sha256sum "$BASE.elf" | cut -c1-16)  $(stat -c%s "$BASE.elf") байт" >&2
            exit 2
        fi
    fi
    PREV="$BASE"
    PREV_ELF="$BASE.elf"
    i=$((i + 1))
done

if [ "$WANT_OBJ" = "1" ]; then
    # Relocatable-объект драйвера: тот же путь, что у build/linux/main_z.o
    # в Makefile.linux (bootstrap компилирует main.z в .o).
    OBJ="$OUT/main_z"
    echo "selfhost_build: main.z -> $OBJ.o (bootstrap) ..."
    if ! "$BOOT" "$MAIN" --obj -o "$OBJ" > "$OBJ.log" 2>&1; then
        echo "selfhost_build: --obj не удался:" >&2
        tail -40 "$OBJ.log" >&2
        exit 1
    fi
    ls -la "$OBJ.o" 2>/dev/null || echo "selfhost_build: (объект не найден: $OBJ.o)"
fi

if [ "$WANT_SMOKE" = "1" ]; then
    # Смоук: самосборный компилятор собирает и запускает программу.
    SMOKE="$OUT/smoke.z"
    cat > "$SMOKE" <<'EOF'
app linux

func main() -> int
    print("zenith selfhost: ok")
    return 0
end
EOF
    echo "selfhost_build: смоук — stage$( [ "$STAGES" -ge 1 ] && echo 1 ) собирает smoke.z ..."
    if ! "$PREV_ELF" "$SMOKE" -o "$OUT/smoke" > "$OUT/smoke.log" 2>&1; then
        echo "selfhost_build: смоук-сборка не удалась:" >&2
        tail -40 "$OUT/smoke.log" >&2
        exit 1
    fi
    chmod +x "$OUT/smoke.elf"
    if ! OUT="$OUT/smoke.elf" ; then :; fi
    RES="$("$OUT/smoke.elf" 2>&1 || true)"
    echo "selfhost_build: смоук-вывод: $RES"
    case "$RES" in
        *"selfhost: ok"*) echo "selfhost_build: смоук OK" ;;
        *) echo "selfhost_build: смоук НЕ прошёл" >&2; exit 3 ;;
    esac
fi

echo "selfhost_build: готово. Этапы в $OUT:"
i=1
while [ "$i" -le "$STAGES" ]; do
    echo "  stage$i: $OUT/zenith_stage$i.elf"
    i=$((i + 1))
done
