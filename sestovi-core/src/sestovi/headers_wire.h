// SPDX-License-Identifier: MIT
#ifndef SESTOVI_HEADERS_WIRE_H
#define SESTOVI_HEADERS_WIRE_H

#include <primitives/block.h>
#include <serialize.h>

// Preserve the historical Zeus HEADERS envelope.
template <typename Stream>
void ReadSestoviHeaderEntry(Stream& stream, CBlockHeader& header)
{
    stream >> header;
    ReadCompactSize(stream); // Transaction count.
    ReadCompactSize(stream); // Block signature size.
}

#endif
