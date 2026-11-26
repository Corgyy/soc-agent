import {createContext,useContext,useEffect,useRef,useState,type ReactNode} from "react";
import {request} from "../data/live";

type LanguageState={language:"original"|"vi";translations:Record<string,string>;register:(text:string)=>()=>void};
const LanguageContext=createContext<LanguageState>({language:"original",translations:{},register:()=>()=>{}});

export function ContentLanguageProvider({children}:{children:ReactNode}){
  const [language,setLanguage]=useState<"original"|"vi">("original");
  const [translations,setTranslations]=useState<Record<string,string>>({});
  const [busy,setBusy]=useState(false),[error,setError]=useState("");
  const [,setRevision]=useState(0);
  const texts=useRef(new Map<string,number>());
  const register=useRef((text:string)=>{texts.current.set(text,(texts.current.get(text)||0)+1);setRevision(value=>value+1);return()=>{const count=(texts.current.get(text)||1)-1;if(count)texts.current.set(text,count);else texts.current.delete(text);setRevision(value=>value+1);};}).current;
  async function vietnamese(){
    setLanguage("vi");setError("");
    const missing=[...texts.current.keys()].filter(text=>text.trim()&&!translations[text]);
    if(!missing.length||busy)return;
    setBusy(true);
    try{
      const result=await request<{translations:string[]}>("web/content-language",{texts:missing});
      setTranslations(old=>({...old,...Object.fromEntries(missing.map((text,index)=>[text,result.translations[index]]))}));
    }catch(e){setError((e as Error).message);}finally{setBusy(false);}
  }
  return <LanguageContext.Provider value={{language,translations,register}}>
    <div className="panel" style={{margin:"12px 20px"}} aria-label="Content language">
      <div className="toolbar"><strong>Content language</strong><button aria-pressed={language==="original"} onClick={()=>setLanguage("original")}>Original</button><button aria-pressed={language==="vi"} disabled={busy} onClick={()=>void vietnamese()}>Tiếng Việt</button></div>
      <small>Giữ nguyên tiêu đề, tên nguồn, raw log, DSL và dữ liệu gốc. Nút Tiếng Việt dịch nội dung giải thích đã tải bằng model đã cấu hình; bấm lại khi mở nội dung mới. Không tạo Investigation hoặc ghi đè report.</small>
      {language==="vi"&&!busy&&<small>{[...texts.current.keys()].filter(text=>text.trim()&&!translations[text]).length} đoạn chưa dịch đang giữ bản gốc; bấm Tiếng Việt để dịch nội dung mới.</small>}
      {busy&&<p role="status">Đang dịch nội dung giải thích; dữ liệu gốc vẫn được giữ nguyên…</p>}
      {error&&<p role="alert">Chưa dịch được, đang hiển thị bản gốc: {error}</p>}
    </div>
    {children}
  </LanguageContext.Provider>;
}

export function ContentText({text,vi}:{text:unknown;vi?:string}){
  const value=typeof text==="string"?text:"";
  const {language,translations,register}=useContext(LanguageContext);
  useEffect(()=>value&&!vi?register(value):undefined,[value,vi,register]);
  return <span lang={language==="vi"&&(vi||translations[value])?"vi":undefined}>{language==="vi"?(vi||translations[value]||value):value}</span>;
}
