void run() {
    try {
        work();
    } catch (...) {
        report();
    }
}
