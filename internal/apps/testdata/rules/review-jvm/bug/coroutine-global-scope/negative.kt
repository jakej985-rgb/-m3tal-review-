package fixture

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

fun start(scope: CoroutineScope) {
    scope.launch {
        work()
    }
}
