import {createContext,useContext,useEffect,useRef,useState,type ReactNode} from "react";
import {request} from "../data/live";

type LanguageState={language:"original"|"vi";translations:Record<string,string>;register:(text:string)=>()=>void};
const LanguageContext=createContext<LanguageState>({language:"original",translations:{},register:()=>()=>{}});

export function ContentLanguageProvider({children}:{children:ReactNode}){
  const [language,setLanguage]=useState<"original"|"vi">(()=>{try{return localStorage.getItem("soc-content-language")==="vi"?"vi":"original";}catch{return "original";}});
  const [translations,setTranslations]=useState<Record<string,string>>({});
  const [busy,setBusy]=useState(false),[error,setError]=useState("");
  const [revision,setRevision]=useState(0);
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
  useEffect(()=>{try{localStorage.setItem("soc-content-language",language);}catch{}},[language]);
  useEffect(()=>{
    if(language!=="vi"||busy||error)return;
    const timer=setTimeout(()=>void vietnamese(),500);
    return()=>clearTimeout(timer);
  },[language,revision,busy,error]);
  return <LanguageContext.Provider value={{language,translations,register}}>
    <div className="content-language-switch" role="group" aria-label="Content language" title="Đổi ngôn ngữ phần giải thích; giữ nguyên raw log, DSL và dữ liệu gốc">
      <button aria-label="Original content (EN)" aria-pressed={language==="original"} onClick={()=>setLanguage("original")}>EN</button>
      <button aria-label="Nội dung tiếng Việt" aria-pressed={language==="vi"} disabled={busy} onClick={()=>void vietnamese()}>VI</button>
      {language==="vi"&&busy&&<small role="status">Đang dịch…</small>}
      {language==="vi"&&error&&<small role="alert" title={error}>Chưa dịch được · bấm VI để thử lại</small>}
    </div>
    {children}
  </LanguageContext.Provider>;
}

export function useContentText(text:unknown,vi?:string){
  const value=typeof text==="string"?text:"";
  const {language,translations,register}=useContext(LanguageContext);
  useEffect(()=>value&&!vi?register(value):undefined,[value,vi,register]);
  const translated=language==="vi"&&(vi||translations[value]);
  return {value:translated||value,lang:translated?"vi":undefined};
}
export function ContentText({text,vi}:{text:unknown;vi?:string}){
  const {value,lang}=useContentText(text,vi);
  return <span lang={lang}>{value}</span>;
}
