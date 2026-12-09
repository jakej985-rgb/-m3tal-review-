package fixture;

import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;

public class Loader {
    public Object load() throws Exception {
        ObjectInputStream in = new ObjectInputStream(null);
        in.setObjectInputFilter((info) -> ObjectInputFilter.Status.ALLOWED);
        return in.readObject();
    }
}
