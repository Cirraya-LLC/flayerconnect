file(READ "${INPUT}" code HEX)
string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," array "${code}")
file(WRITE "${OUTPUT}" "alignas(8) static constexpr unsigned char ${NAME}_bpf[] = {${array}};\n")
