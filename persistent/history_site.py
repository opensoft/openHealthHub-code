"""015 historical drill only. Extend the isolated fixture's in-process dispatch."""

# Loaded in guarded.py's fixture namespace only for this drill.
ordinary_handler = handle


def handle(peer, data):
    tx = peer.transactions
    event = data.get("event")
    if data.get("action") == "historical_receipt":
        check(peer.role == "practice" and tx.prior(event))
        from base64 import b64decode
        action = tx.confirm(event)
        check(action == "review_withdrawal" and not hasattr(tx, "withdrawal"))
        channel, mid = tx.channel, event["message_id"]
        msg = channel.unpack("notify", packet(tx.endpoint.packet))
        bound = (tx.fingerprint([channel.tenant,channel.chart]), mid, peer.gate.binding(channel,msg))
        signed = channel.unpack("receipt/"+mid, b64decode(tx.endpoint.answer, validate=True))
        with reading() as sql:
            stamp = tx.receipt(sql, bound, signed, event["change"], True)
            check(stamp)
        tx.withdrawal = event, bound, signed, stamp
        return action
    if data.get("action") == "committed_withdrawal":
        check(tx.prior(event))
        with reading() as sql:
            if peer.role == "chart":
                check(tx.chart_accepted(sql, event))
                row, = sql("SELECT binding FROM ehr_outbox WHERE pair=%s AND scope=%s "
                           "AND source_event=%s AND message_id=%s",
                           (peer.gate.pair_id(peer.cfg), tx.channel.scope,
                            event["source_event_id"], event["message_id"]))
                return row[0]
            original, bound, signed, stamp = tx.withdrawal
            check(original == event and tx.receipt(sql, bound, signed, event["change"], True) == stamp)
            return bound[2]
    if (data.get("action") == "crash_receive" and event["change"]["type"] == "withdrawal"):
        check(peer.role == "practice" and data["boundary"] == "ordinary" and tx.prior(event))
        message = tx.channel.unpack("notify", packet(data["frame"]))
        check(all(event[key] == value for key, value in tx.project(message).items()))
        return interrupt_receiver(tx, data["frame"], "ordinary")
    return ordinary_handler(peer, data)
