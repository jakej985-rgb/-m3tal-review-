fn main() {
    let first = std::env::args().next().unwrap_or_default();
    println!("{first}");
}
