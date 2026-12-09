package fixture;

import java.io.ObjectInputStream;

public class Loader {
    public Object load() throws Exception {
        ObjectInputStream in = new ObjectInputStream(null);
        return in.readObject();
    }
}
