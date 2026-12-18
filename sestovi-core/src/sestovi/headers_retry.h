// SPDX-License-Identifier: MIT
#pragma once

namespace sestovi::net {
// Retire or retry only a pending provisional full-block request with no
// outstanding candidate. A throttled or unavailable GETHEADERS request
// must leave the retry pending for the next send loop. No peer is punished.
// Caller owns the peer's message-processing lock.
template <typename SendRequest>
bool RetryProvisionalHeaders(bool& pending, bool candidate_outstanding,
                             unsigned failures, bool retry_delay_elapsed,
                             bool automatic_unpermissioned_outbound,
                             SendRequest&& send_request)
{
    if (!pending || candidate_outstanding) return false;
    if (failures >= 2) {
        pending = false;
        // Yield automatic outbound sync; leave manual, inbound and
        // permissioned peers connected.
        return automatic_unpermissioned_outbound;
    }
    if (retry_delay_elapsed && send_request()) pending = false;
    return false;
}
} // namespace sestovi::net
