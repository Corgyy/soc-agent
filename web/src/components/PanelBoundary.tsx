import { Component, type ReactNode } from "react";
export class PanelBoundary extends Component<
  { children: ReactNode },
  { error: string }
> {
  state = { error: "" };
  static getDerivedStateFromError(error: Error) {
    return { error: error.message };
  }
  render() {
    return this.state.error ? (
      <section className="panel">
        <h3>Visualization unavailable</h3>
        <p className="muted">{this.state.error}</p>
        <button onClick={() => this.setState({ error: "" })}>
          Retry visualization
        </button>
        <button onClick={() => location.reload()}>Reload Web</button>
      </section>
    ) : (
      this.props.children
    );
  }
}
