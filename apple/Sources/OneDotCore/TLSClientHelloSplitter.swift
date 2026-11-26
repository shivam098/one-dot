import Foundation

public struct SNISpan: Equatable, Sendable {
    public let start: Int
    public let end: Int
    public let serverName: String
}

public enum TLSClientHelloSplitter {
    /// Parses a single TLS Handshake ClientHello record and returns the byte range of the SNI hostname.
    public static func findSNI(in data: Data) -> SNISpan? {
        let bytes = [UInt8](data)
        guard bytes.count >= 44, bytes[0] == 0x16, bytes[1] == 0x03 else {
            return nil
        }
        let recordLen = Int(bytes[3]) << 8 | Int(bytes[4])
        let end = min(bytes.count, 5 + recordLen)
        var pos = 5
        guard pos + 4 <= end, bytes[pos] == 0x01 else {
            return nil
        }
        let hsLen = (Int(bytes[pos + 1]) << 16) | (Int(bytes[pos + 2]) << 8) | Int(bytes[pos + 3])
        pos += 4
        let hsEnd = min(end, pos + hsLen)

        // Skip client_version (2) + random (32)
        pos += 34
        guard pos + 1 <= hsEnd else { return nil }
        let sidLen = Int(bytes[pos])
        pos += 1 + sidLen

        guard pos + 2 <= hsEnd else { return nil }
        let csLen = Int(bytes[pos]) << 8 | Int(bytes[pos + 1])
        pos += 2 + csLen

        guard pos + 1 <= hsEnd else { return nil }
        let compLen = Int(bytes[pos])
        pos += 1 + compLen

        guard pos + 2 <= hsEnd else { return nil }
        let extTotal = Int(bytes[pos]) << 8 | Int(bytes[pos + 1])
        pos += 2
        let extEnd = min(hsEnd, pos + extTotal)

        while pos + 4 <= extEnd {
            let extType = Int(bytes[pos]) << 8 | Int(bytes[pos + 1])
            let extLen = Int(bytes[pos + 2]) << 8 | Int(bytes[pos + 3])
            pos += 4
            if pos + extLen > extEnd { break }

            if extType == 0x0000 && extLen >= 5 {
                let listLen = Int(bytes[pos]) << 8 | Int(bytes[pos + 1])
                var p = pos + 2
                let listEnd = min(pos + extLen, p + listLen)
                while p + 3 <= listEnd {
                    let nameType = bytes[p]
                    let nameLen = Int(bytes[p + 1]) << 8 | Int(bytes[p + 2])
                    p += 3
                    if p + nameLen > listEnd { break }
                    if nameType == 0x00 && nameLen > 0 {
                        let nameData = Data(bytes[p ..< (p + nameLen)])
                        if let host = String(data: nameData, encoding: .utf8) {
                            return SNISpan(start: p, end: p + nameLen, serverName: host)
                        }
                    }
                    p += nameLen
                }
            }
            pos += extLen
        }
        return nil
    }

    /// Computes TCP segment cut offsets that split TLS SNI or HTTP Host headers across packets.
    public static func computeSplitOffsets(for payload: Data) -> [Int] {
        guard payload.count > 2 else { return [] }
        if let span = findSNI(in: payload) {
            let mid = span.start + (span.end - span.start) / 2
            var cuts: [Int] = []
            if span.start > 2 { cuts.append(2) }
            if span.start > 2 && span.start < payload.count { cuts.append(span.start) }
            if mid > span.start && mid < payload.count { cuts.append(mid) }
            return cuts
        }

        if let text = String(data: payload.prefix(512), encoding: .isoLatin1) {
            let lower = text.lowercased()
            let methods = ["get ", "post ", "head ", "put ", "delete ", "options ", "patch "]
            if methods.contains(where: { lower.hasPrefix($0) }),
               let range = lower.range(of: "\r\nhost:") {
                let idx = lower.distance(from: lower.startIndex, to: range.lowerBound)
                if idx + 4 < payload.count {
                    return [idx + 4]
                }
            }
        }

        if payload.first == 0x16 && payload.count > 5 {
            return [1, 5]
        }
        return []
    }

    /// Splits payload into Data chunks according to computed DPI bypass cut points.
    public static func splitChunks(_ payload: Data) -> [Data] {
        let cuts = computeSplitOffsets(for: payload)
        guard !cuts.isEmpty else { return [payload] }
        var chunks: [Data] = []
        var prev = 0
        for cut in cuts where cut > prev && cut < payload.count {
            chunks.append(payload.subdata(in: prev ..< cut))
            prev = cut
        }
        if prev < payload.count {
            chunks.append(payload.subdata(in: prev ..< payload.count))
        }
        return chunks
    }
}
