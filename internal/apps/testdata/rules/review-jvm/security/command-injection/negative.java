package fixture;

public class Runner {
    public Process run() throws Exception {
        return new ProcessBuilder("echo", "hi").start();
    }
}
