package fixture;

public class Runner {
    public Process run() throws Exception {
        return Runtime.getRuntime().exec("echo hi");
    }
}
