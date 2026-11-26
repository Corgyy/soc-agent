import { createRoot } from "react-dom/client";
import { LiveWorkspace } from "./live/LiveWorkspace";
import "./styles.css";
import {ContentLanguageProvider} from "./live/ContentLanguage";

createRoot(document.getElementById("root")!).render(<ContentLanguageProvider><LiveWorkspace /></ContentLanguageProvider>);
