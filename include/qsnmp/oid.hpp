// qsnmp/oid.hpp — user-friendly OBJECT IDENTIFIER value type.
//
// Owns its arcs (no views). Ordering is lexicographic by arc, which is
// exactly the MIB traversal order required by RFC 3416 §4.2.2.1, so Oid can
// be used directly as the key of an ordered MIB map.
#pragma once

#include <algorithm>
#include <compare>
#include <initializer_list>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include <QtCore/QHashFunctions>
#include <QtCore/QString>

#include <asn1/asn1.hpp>

namespace qsnmp {

class Oid {
public:
    Oid() = default;
    Oid(std::initializer_list<quint64> arcs)
        : arcs_(arcs) {}
    explicit Oid(std::vector<quint64> arcs)
        : arcs_(std::move(arcs)) {}

    // Parse dotted notation ("1.3.6.1.2.1.1.1.0") — STRICT: nullopt unless
    // the result is an X.660-valid, encodable OID (>= 2 arcs, first <= 2,
    // ...). Subtree prefixes that are legitimately partial (e.g. "1") go
    // through prefix() instead.
    static std::optional<Oid> fromString(std::string_view dotted) {
        auto oid = prefix(dotted);
        if (!oid || !oid->isValid())
            return std::nullopt;
        return oid;
    }
    static std::optional<Oid> fromString(QStringView dotted) {
        const QByteArray latin1 = dotted.toLatin1();
        return fromString(std::string_view(latin1.constData(), static_cast<std::size_t>(latin1.size())));
    }

    // Relaxed parse for subtree PREFIXES — walk roots, GetNext cursors, MIB
    // registration roots: any >= 1 dotted arcs ("1", "1.3"). The result may
    // not be encodable as a varbind name (isValid() can be false) — it names
    // a position in the tree, not an object. Receive-side liberality for
    // such OIDs in requests is unaffected.
    static std::optional<Oid> prefix(std::string_view dotted) {
        if (dotted.empty())
            return std::nullopt;
        std::vector<quint64> arcs;
        quint64 acc = 0;
        bool haveDigit = false;
        for (std::size_t i = 0; i <= dotted.size(); ++i) {
            if (i == dotted.size() || dotted[i] == '.') {
                if (!haveDigit)
                    return std::nullopt;
                arcs.push_back(acc);
                acc = 0;
                haveDigit = false;
                continue;
            }
            const char c = dotted[i];
            if (c < '0' || c > '9')
                return std::nullopt;
            const auto d = static_cast<quint64>(c - '0');
            if (acc > (~quint64{0} - d) / 10)
                return std::nullopt; // arc would overflow 64 bits
            acc = acc * 10 + d;
            haveDigit = true;
        }
        return Oid(std::move(arcs));
    }
    static std::optional<Oid> prefix(QStringView dotted) {
        const QByteArray latin1 = dotted.toLatin1();
        return prefix(std::string_view(latin1.constData(), static_cast<std::size_t>(latin1.size())));
    }

    [[nodiscard]] QString toString() const {
        QString out;
        for (std::size_t i = 0; i < arcs_.size(); ++i) {
            if (i)
                out += u'.';
            out += QString::number(arcs_[i]);
        }
        return out;
    }

    [[nodiscard]] std::span<const quint64> arcs() const noexcept {
        return arcs_;
    }
    [[nodiscard]] qsizetype size() const noexcept {
        return static_cast<qsizetype>(arcs_.size());
    }
    [[nodiscard]] bool isEmpty() const noexcept {
        return arcs_.empty();
    }
    quint64 operator[](qsizetype i) const noexcept {
        return arcs_[static_cast<std::size_t>(i)];
    }

    // X.660 structural constraints (also enforced by the BER encoder).
    [[nodiscard]] bool isValid() const noexcept {
        return arcs_.size() >= 2 && arcs_[0] <= 2 && (arcs_[0] == 2 || arcs_[1] < 40);
    }

    // SMI ObjectName limits (RFC 3416 §4.1): at most 128 sub-identifiers,
    // each at most 2^32-1. Deliberately separate from isValid(): a 1-arc
    // GetNext cursor is within these limits but not a valid encodable OID.
    [[nodiscard]] bool withinSmiLimits() const noexcept {
        if (arcs_.size() > 128)
            return false;
        return std::ranges::all_of(arcs_, [](quint64 arc) { return arc <= 0xFFFFFFFFULL; });
    }

    // True when this OID equals `prefix` or lies in its subtree.
    [[nodiscard]] bool startsWith(const Oid & prefix) const noexcept {
        return arcs_.size() >= prefix.arcs_.size() &&
               std::equal(prefix.arcs_.begin(), prefix.arcs_.end(), arcs_.begin());
    }

    Oid & append(quint64 arc) {
        arcs_.push_back(arc);
        return *this;
    }
    [[nodiscard]] Oid appended(quint64 arc) const {
        Oid out = *this;
        out.append(arc);
        return out;
    }
    [[nodiscard]] Oid parent() const {
        if (arcs_.empty())
            return {};
        return Oid(std::vector<quint64>(arcs_.begin(), arcs_.end() - 1));
    }

    // Lexicographic by arc — MIB order (RFC 3416 §4.2.2.1).
    friend bool operator==(const Oid &, const Oid &) = default;
    friend auto operator<=>(const Oid &, const Oid &) = default;

    friend std::size_t qHash(const Oid & o, std::size_t seed = 0) noexcept {
        return qHashRange(o.arcs_.begin(), o.arcs_.end(), seed);
    }

    // --- wire bridging --------------------------------------------------- //

    static Oid fromWire(const asn1::oid & o) {
        return Oid(std::vector<quint64>(o.arcs().begin(), o.arcs().end()));
    }
    [[nodiscard]] asn1::oid toWire() const {
        return asn1::oid(std::vector<std::uint64_t>(arcs_.begin(), arcs_.end()));
    }

private:
    std::vector<quint64> arcs_;
};

} // namespace qsnmp
