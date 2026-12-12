import std;
import binary;
import os;

// Fixed-size local policy input: five big-endian u64s and a checkout hash.
// The signer checks the same rules independently. No secrets enter Goose.
fn allowed(data: const u8[:]) -> bool {
    if data.len != 72 { return false; }
    let price, a = binary::read_u64be(data, 0);
    let limit, b = binary::read_u64be(data, 8);
    let height, c = binary::read_u64be(data, 16);
    let expiry, d = binary::read_u64be(data, 24);
    let deadline, e = binary::read_u64be(data, 32);
    if !a || !b || !c || !d || !e { return false; }
    if price == 0 || price > limit || limit > 125 { return false; }
    if height >= expiry || expiry >= deadline { return false; }
    return deadline - height <= 32 && deadline - expiry == 1;
}

fn main() {
    var request: u8[>..] = [];
    assert(read_file("request.bin", request));
    var response: u8[>..] = [];
    if allowed(request) {
        response.append("ALLOW");
        response.append(request);
    } else {
        response.append("DENY");
    }
    assert(write_file("decision.bin", response));
}
