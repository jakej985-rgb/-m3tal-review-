package fixture

import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.launch

fun start() {
    GlobalScope.launch {
        work()
    }
}
