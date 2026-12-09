package fixture;

public class Debug {
    public void log(String message) {
        System.getLogger("fixture").log(System.Logger.Level.INFO, message);
    }
}
