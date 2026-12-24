"""A pool of processes that can always be stopped.

If a file raises an error, `scan_files` leaves its `with` block, and Python kills the workers. With Python's own pool, a
worker that is killed while it sends a result keeps the lock for the results. Then `scan_files` never returns, as a
thread of the pool waits for that lock. It happens to the original about once in a thousand such errors.
"""
import multiprocessing
from multiprocessing import pool
from types import FunctionType
from types import SimpleNamespace

ORIGINAL = pool.Pool, pool.Pool._terminate_pool.__func__, multiprocessing.Pool
# Seconds to wait for a worker that is sending, or that has been killed. Either takes less than a millisecond, unless
# the program handles the signal in its own way.
PATIENCE = 1


class Pool(pool.Pool):
    @classmethod
    def _terminate_pool(
        cls, taskqueue, inqueue, outqueue, workers, change_notifier, worker_handler, task_handler, result_handler, cache,
    ):
        """Python's does the same, but tells the thread that reads the results to stop before it kills the workers."""
        worker_handler._state = task_handler._state = pool.TERMINATE
        change_notifier.put(None)
        cls._help_stuff_finish(inqueue, task_handler, len(workers))
        # From here on, no worker is started.
        worker_handler.join()

        # While this process has the lock, no worker can die with it. As results are still read, it is soon free.
        lock = outqueue._wlock
        held = lock.acquire(timeout=PATIENCE)
        for worker in workers:
            if worker.exitcode is None:
                worker.terminate()
        for worker in workers:
            worker.join(PATIENCE)
        if held or lock.acquire(timeout=PATIENCE):
            lock.release()
        elif not any(worker.is_alive() for worker in workers):
            # One died with it after all, maybe in the middle of a result. Nobody can read on from there.
            outqueue._writer.close()
            lock.release()

        result_handler._state = pool.TERMINATE
        try:
            if result_handler.is_alive():
                outqueue.put(None)
        except OSError:
            # Closed above, which ends the thread, too.
            pass
        task_handler.join()
        result_handler.join()
        for worker in workers:
            worker.join()


def make_pool(processes=None, initializer=None, initargs=()):
    return Pool(processes, initializer, initargs, context=multiprocessing.Pool.__self__.get_context())


def with_this_pool(scan_files, module):
    """Upstream's `scan_files`, unchanged, for which `mp.Pool` is the one above. If a program has replaced something
    about pools, it gets that."""
    names = vars(module)
    if (
        names.get('mp') is not multiprocessing or type(scan_files) is not FunctionType
        or (pool.Pool, getattr(pool.Pool._terminate_pool, '__func__', None), multiprocessing.Pool) != ORIGINAL
    ):
        return scan_files
    mp = SimpleNamespace(Pool=make_pool, cpu_count=multiprocessing.cpu_count)
    function = FunctionType(
        scan_files.__code__, {**names, 'mp': mp}, scan_files.__name__, scan_files.__defaults__, scan_files.__closure__,
    )
    function.__kwdefaults__ = scan_files.__kwdefaults__
    return function
