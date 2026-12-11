import type {TitleProvenance as Provenance} from "../data/cases";

export function titleSourceLabel(value?:Provenance){
  if(value?.source==="saved-presentation"){
    if(value.method==="saved-investigation-synthesis")return "Tổng hợp từ nội dung điều tra";
    if(value.method==="report-synthesis")return "Tổng hợp cùng báo cáo";
    if(value.method==="saved-query-agent-evidence-review")return "Bản tổng hợp đã hiệu đính";
    return "Tên từ metadata đã lưu";
  }
  if(value?.source==="finding-labels")return "Tên ghép từ loại Finding";
  if(value?.generationStatus==="failed")return "Chưa tạo được tên · model lỗi";
  if(value?.generationStatus==="no-data")return "Chưa đủ dữ liệu để đặt tên";
  if(value?.source==="placeholder")return "Nhãn dự phòng · chưa có tên phân tích";
  if(value?.source==="saved-title")return "Tên đã lưu · chưa rõ cách tạo";
  return "Chưa có thông tin nguồn tên";
}
export function TitleSourceLabel({value}:{value?:Provenance}){
  return <small className="title-source-label">{titleSourceLabel(value)}</small>;
}
export function TitleProvenance({value}:{value?:Provenance}){
  return <details className="title-provenance"><summary>Thông tin tiêu đề</summary><p>{titleSourceLabel(value)}</p>
    <p>{value?.source==="saved-presentation"
      ?value.method==="saved-investigation-synthesis"
        ?"Khi kết thúc lượt điều tra, model đọc báo cáo, Findings, đầu mối và metadata query đã lưu của chính lượt đó để tạo tên. Đây là mô tả từ dữ liệu được cung cấp, không phải bằng chứng xác nhận tấn công."
        :value.method==="report-synthesis"
        ?"Tên được model tạo trong cùng lần tổng hợp báo cáo, từ ngữ cảnh điều tra đã cung cấp; khi mở trang chỉ đọc metadata đã lưu. Đây là tên mô tả, không phải xác nhận mọi kết luận."
        :value.method==="saved-query-agent-evidence-review"
          ?"Bản nháp được model tạo từ nội dung điều tra đã lưu, sau đó hiệu đính theo bằng chứng và lưu lại. Tên hiển thị có thể khác đầu ra model ban đầu; không phải kết quả model vừa chạy khi mở trang."
          :"Tên lấy từ metadata đã lưu cho lượt điều tra này. Chỉ thông tin bên dưới cho biết nguồn đã ghi nhận; không suy ra đây là tên do model tạo."
      :value?.source==="finding-labels"
        ?"Hệ thống lấy tối đa hai loại Finding có nguồn từ investigation_model và evidence_refs, thay dấu gạch dưới bằng khoảng trắng rồi thêm Review. Đây là quy tắc định dạng, không có lần phân tích đặt tên riêng."
        :value?.source==="placeholder"
          ?"Investigation review / Unresolved investigation là nhãn dự phòng viết sẵn khi thiếu tên hợp lệ. Nhãn không xác định loại tấn công."
          :"Tên đã tồn tại trong hồ sơ; thiếu lịch sử tạo tên nên không thể khẳng định model đã phân tích để đặt tên."}</p>
    {value?.stalePresentation&&<p className="gap">Nguồn điều tra đã thay đổi; tên tổng hợp cũ không được dùng. Hiện đang hiển thị tên dự phòng.</p>}
    <dl>{Object.entries({"Phương thức":value?.method,"Model":value?.model,"Đã hiệu đính":value?.reviewed===undefined?undefined:value.reviewed?"Có":"Chưa ghi nhận",
      "Thời gian tạo":value?.generated_at,"Run":value?.run_id,"Turn":value?.turn_id,"Thread":value?.thread_id,
      "Dấu vết nguồn":value?.source_fingerprint,"Trường dữ liệu":value?.field,"Loại Finding":value?.kinds?.join(" / ")})
      .filter(([,v])=>v!==undefined&&v!=="").map(([k,v])=><div key={k} style={{display:"contents"}}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
  </details>;
}
