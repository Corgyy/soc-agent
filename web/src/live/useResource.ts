import { useEffect, useState } from "react";
export function useResource<T>(
  loader: (signal: AbortSignal) => Promise<T>,
  interval = 30000,
  shouldPoll?: (data: T) => boolean,
) {
  type State = {
    data?: T;
    error: string;
    loading: boolean;
    refreshing: boolean;
    updatedAt?: string;
    loader?: typeof loader;
  };
  const [state, setState] = useState<State>({
    error: "",
    loading: true,
    refreshing: false,
  });
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    let active = true,
      timer: ReturnType<typeof setTimeout>,
      controller: AbortController | undefined,
      failures = 0,
      version = 0,
      pollAllowed = true;
    async function load() {
      const call = ++version;
      if (!active) return;
      if (document.hidden && call > 1) {
        timer = setTimeout(load, interval || 30000);
        return;
      }
      controller?.abort();
      controller = new AbortController();
      setState((s) =>
        s.loader === loader
          ? { ...s, refreshing: true }
          : { error: "", loading: true, refreshing: true, loader },
      );
      try {
        const data = await loader(controller.signal);
        pollAllowed = shouldPoll ? shouldPoll(data) : true;
        if (active && call === version) {
          setState({
            data,
            error: "",
            loading: false,
            refreshing: false,
            updatedAt: new Date().toISOString(),
            loader,
          });
          failures = 0;
        }
      } catch (e) {
        if (active && call === version) {
          failures++;
          setState((s) => ({
            ...s,
            error: (e as Error).message,
            loading: false,
            refreshing: false,
            loader,
          }));
        }
      }
      if (active && call === version && interval && pollAllowed)
        timer = setTimeout(
          load,
          Math.min(interval * 2 ** Math.min(failures, 3), 180000),
        );
    }
    load();
    const visible = () => {
      if (!document.hidden && interval && pollAllowed) {
        clearTimeout(timer);
        load();
      }
    };
    document.addEventListener("visibilitychange", visible);
    return () => {
      active = false;
      version++;
      clearTimeout(timer);
      controller?.abort();
      document.removeEventListener("visibilitychange", visible);
    };
  }, [loader, interval, revision, shouldPoll]);
  return {
    ...state,
    data: state.loader === loader ? state.data : undefined,
    error: state.loader === loader ? state.error : "",
    loading: state.loader !== loader || state.loading,
    refresh: () => setRevision((r) => r + 1),
  };
}
