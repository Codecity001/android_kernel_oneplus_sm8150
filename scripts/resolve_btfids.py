# SPDX-License-Identifier: GPL-2.0
"""Resolve include/linux/btf_ids.h lists and sets in little-endian ELF64."""

import re
import struct
import sys


def require(condition, message):
    if not condition:
        raise ValueError(message)


def string(table, offset):
    return table[offset:table.index(b'\0', offset)]


def iterator_seq_id(btf, names, offsets, meta):
    # ThinLTO can leave several seq_file types. The iterator helpers
    # require the exact pointee of bpf_iter_meta.seq, not a namesake.
    def record(index, kind):
        require(0 < index < len(offsets), 'bad iterator type reference')
        pos = offsets[index]
        name, info, target = struct.unpack_from('<III', btf, pos)
        require(info >> 24 == kind, 'unexpected iterator type')
        return string(names, name), target, pos + 12

    _, _, fields = record(meta, 4)
    name, union, bit = struct.unpack_from('<III', btf, fields)
    require(not name and not bit, 'expected anonymous metadata union')
    _, _, fields = record(union, 5)
    name, pointer, bit = struct.unpack_from('<III', btf, fields)
    require(string(names, name) == b'seq' and not bit, 'missing iterator seq')
    _, target, _ = record(pointer, 2)
    name, _, _ = record(target, 4)
    require(name == b'seq_file', 'unexpected iterator seq type')
    return target


def type_ids(btf):
    header = struct.unpack_from('<HBB5I', btf)
    magic, version, flags, size, offset, length, strings, count = header
    require((magic, version, flags, size) == (0xeb9f, 1, 0, 24), 'bad BTF header')
    require(offset == 0 and length == strings and size + length + count == len(btf),
            'bad BTF section bounds')
    require(0 < count <= 0x1000000 and btf[-1] == 0, 'bad BTF strings')
    names = btf[size + strings:]
    kinds = {4: b'struct', 5: b'union', 8: b'typedef', 12: b'func'}
    # Extra payload per type and per member in include/uapi/linux/btf.h.
    fixed = {1: 4, 3: 12, 14: 4}
    member = {4: 12, 5: 12, 6: 8, 13: 8, 15: 12}
    ids = {}
    pos = size
    offsets = [0]
    while pos < size + length:
        name, info, _ = struct.unpack_from('<III', btf, pos)
        kind = (info >> 24) & 0x7f
        index = len(offsets)
        offsets.append(pos)
        require(1 <= kind <= 15 and index < 0xfffff, 'unsupported BTF type')
        if kind in kinds and name:
            ids.setdefault((kinds[kind], string(names, name)), index)
        pos += 12 + fixed.get(kind, 0) + member.get(kind, 0) * (info & 0xffff)
    require(pos == size + length, 'truncated BTF types')
    meta = ids.get((b'struct', b'bpf_iter_meta'))
    if meta:
        ids[b'struct', b'seq_file'] = iterator_seq_id(btf, names, offsets, meta)
    return ids


def resolve(image):
    header = image.read(64)
    require(header[:6] == b'\x7fELF\x02\x01', 'expected little-endian ELF64')
    table, = struct.unpack_from('<Q', header, 40)
    stride, count, names = struct.unpack_from('<HHH', header, 58)
    section = struct.Struct('<IIQQQQIIQQ')
    symbol = struct.Struct('<IBBHQQ')
    require(stride == section.size and names < count, 'bad ELF header')
    image.seek(table)
    headers = list(section.iter_unpack(image.read(count * stride)))

    def read(index):
        offset, length = headers[index][4:6]
        image.seek(offset)
        data = image.read(length)
        require(len(data) == length, 'truncated ELF section')
        return data

    labels = read(names)
    sections = {string(labels, h[0]): i for i, h in enumerate(headers)}
    ids = type_ids(read(sections[b'.BTF']))
    target = sections[b'.BTF_ids']
    base, offset, length = headers[target][3:6]
    data = bytearray(read(target))
    require(length and not any(data), 'expected zeroed .BTF_ids')
    symtab = sections[b'.symtab']
    strings = read(headers[symtab][6])
    sets = []
    used = set()
    for name, _, _, index, value, size in symbol.iter_unpack(read(symtab)):
        if index != target:
            continue
        label = string(strings, name)
        if not label.startswith(b'__BTF_ID__'):
            continue
        pos = value - base
        require(pos >= 0 and pos % 4 == 0 and pos not in used and
                size >= 4 and size % 4 == 0 and pos + size <= length, label)
        used.add(pos)
        if label.startswith(b'__BTF_ID__set__'):
            sets.append((pos, size))
            continue
        match = re.fullmatch(rb'__BTF_ID__(\w+?)__(\w+)__\d+(?:\..*)?', label)
        require(match and size == 4, label)
        struct.pack_into('<I', data, pos, ids[match.groups()])

    require(used, 'no BTF ID symbols')
    end = 0
    for pos, size in sorted(sets):
        require(pos >= end, 'overlapping BTF sets')
        end = pos + size
        members = struct.Struct('<%dI' % (size // 4 - 1))
        values = members.unpack_from(data, pos + 4)
        struct.pack_into('<I', data, pos, len(values))
        members.pack_into(data, pos + 4, *sorted(values))

    image.seek(offset)
    image.write(data)


if __name__ == '__main__':
    try:
        with open(sys.argv[1], 'r+b') as image:
            resolve(image)
    except (OSError, ValueError, IndexError, KeyError, struct.error) as error:
        sys.exit('resolve_btfids: %s' % error)
