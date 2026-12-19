"""015 historical drill only. Extend the isolated fixture's in-process dispatch."""

# Loaded in guarded.py's fixture namespace only for this drill.
ordinary_handler = handle


def handle(peer, data):
    tx = peer.transactions
    event = data.get("event")
    if data.get("action") == "historical_receipt":
        check(peer.role == "practice" and tx.prior(event))
        return tx.confirm(event)
    if (data.get("action") == "crash_receive" and event["change"]["type"] == "withdrawal"):
        check(peer.role == "practice" and data["boundary"] == "ordinary" and tx.prior(event))
        message = tx.channel.unpack("notify", packet(data["frame"]))
        check(all(event[key] == value for key, value in tx.project(message).items()))
        return interrupt_receiver(tx, data["frame"], "ordinary")
    return ordinary_handler(peer, data)
