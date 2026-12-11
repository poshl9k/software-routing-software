import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, useLocation } from "react-router-dom";
import { expect, it, vi } from "vitest";
import { RouterProvider } from "../state";
import { emptyConfiguration, sampleConfiguration } from "../fixtures";
import { DHCP } from "../pages/Services";
import Firewall from "../pages/Firewall";
import { Tunnels } from "../pages/ConnectionEditors";
import Maintenance from "../pages/Maintenance";
import App from "../App";

function setup(configuration=sampleConfiguration, extras: (path:string,init?:RequestInit)=>Response|Promise<Response> = ()=>new Response("{}")) {
  const fetch=vi.fn(async(path:string,init?:RequestInit)=>
    path==="/api/auth/me"?new Response(JSON.stringify({id:1,username:"admin",role:"admin"}))
    :path==="/api/versions"?new Response(JSON.stringify([{id:1,status:"draft",configuration}]))
    :extras(path,init));
  vi.stubGlobal("fetch",fetch); return fetch;
}
function mount(node:React.ReactNode){render(<MemoryRouter><RouterProvider>{node}</RouterProvider></MemoryRouter>);}

it("shows a warning instead of crashing when ping has no replies",async()=>{
  setup(emptyConfiguration,(path)=>path==="/api/diag/ping"
    ?new Response(JSON.stringify({sent:4,received:0,loss_pct:100,min_avg_max_ms:null}))
    :new Response("{}"));
  const user=userEvent.setup();
  render(<MemoryRouter initialEntries={["/maintenance?tab=diagnostics"]}><App/></MemoryRouter>);
  const card=(await screen.findByText("Диагностика ping")).closest(".card") as HTMLElement;
  await user.type(within(card).getByLabelText("Узел"),"192.0.2.1");
  const pingButton=within(card).getByRole("button",{name:"Ping"});
  await waitFor(()=>expect(pingButton).toBeEnabled());
  await user.click(pingButton);
  expect(await within(card).findByText(/Ответов нет/)).toBeVisible();
  expect(within(card).queryByText(/min\/avg\/max/)).toBeNull();
});

it("loads runtime leases in the DHCP leases tab",async()=>{
  setup(emptyConfiguration,(path)=>path==="/api/dhcp/leases"?new Response(JSON.stringify([{ip:"192.168.1.5",mac:"aa:bb",hostname:"laptop",subnet:"192.168.1.0/24",expires_in:90}])):path==="/api/dhcp/notes"?new Response(JSON.stringify({notes:[]})):new Response("{}"));
  const user=userEvent.setup();mount(<DHCP/>);await user.click(screen.getByRole("tab",{name:"Аренды"}));expect(await screen.findByText("laptop")).toBeVisible();expect(screen.getByText("1 мин")).toBeVisible();
});
it("opens the tunnel peer QR dialog from a blob response",async()=>{
  Object.defineProperty(URL,"createObjectURL",{configurable:true,value:vi.fn(()=>"blob:qr")});Object.defineProperty(URL,"revokeObjectURL",{configurable:true,value:vi.fn()});const fetch=setup(sampleConfiguration,(path)=>path.includes("/qr")?new Response("png",{headers:{"Content-Type":"image/png"}}):new Response("{}"));
  const user=userEvent.setup();mount(<Tunnels/>);await user.click(await screen.findByRole("tab",{name:"Серверы"}));await user.click(await screen.findByRole("button",{name:"Открыть"}));
  const editor=screen.getByRole("dialog",{name:"Туннель: wg_office · WireGuard · Сервер"});
  expect(editor.querySelector("input, select, textarea")).toBeNull();
  // The peers tab is available right in view mode, without entering edit mode.
  expect(within(editor).queryByRole("tab",{name:"Пиры"})).toBeInTheDocument();
  await user.click(within(editor).getByRole("button",{name:"Изменить"}));
  await user.click(within(editor).getByRole("tab",{name:"Пиры"}));
  await user.click(within(editor).getByRole("button",{name:"QR"}));
  expect(await screen.findByRole("img",{name:/QR-код пира/})).toBeVisible();
  expect(fetch).toHaveBeenCalledWith(expect.stringContaining("/api/tunnels/wg_office/peer/alina_laptop/qr"),expect.objectContaining({credentials:"include"}));
});
it("generates tunnel keys and fills private key plus AWG parameters",async()=>{
  const cfg={...emptyConfiguration,tunnels:[]};
  const fetch=setup(cfg,(path,init)=>path==="/api/keygen/tunnel"?new Response(JSON.stringify({private_key:"a".repeat(44),public_key:"b".repeat(44),obfuscation:{Jc:4,Jmin:35,Jmax:90,S1:12,S2:95,H1:11,H2:12,H3:13,H4:14}})):new Response(JSON.stringify({id:1,status:"draft",configuration:JSON.parse(String(init?.body))})));
  const user=userEvent.setup();mount(<Tunnels/>);await user.click(await screen.findByRole("button",{name:"+ Добавить туннель"}));await user.click(screen.getByRole("button",{name:"Поднять сервер"}));await user.click(screen.getByRole("button",{name:"Продолжить"}));await user.selectOptions(screen.getByLabelText("Протокол нового туннеля"),"awg");await user.click(screen.getByRole("button",{name:"Продолжить"}));await user.click(screen.getByRole("button",{name:"Создать туннель"}));
  const editor=await screen.findByRole("dialog",{name:/Туннель:/});
  await user.click(within(editor).getByRole("button",{name:"Сгенерировать ключи"}));await waitFor(()=>expect(within(editor).getByLabelText("Приватный ключ")).toHaveValue("a".repeat(44)));
  expect(fetch).toHaveBeenCalledWith("/api/keygen/tunnel",expect.objectContaining({method:"POST",body:JSON.stringify({protocol:"awg"})}));
  await user.click(within(editor).getByText("Показать дополнительные настройки"));
  expect(within(editor).getByLabelText("H4")).toHaveValue("14");expect(within(editor).getByLabelText("Jmin")).toHaveValue("35");
});
it("generates and fills a peer PSK",async()=>{
  const fetch=setup(sampleConfiguration,(path)=>path==="/api/keygen/peer"?new Response(JSON.stringify({preshared_key:"p".repeat(44)})):new Response("{}"));
  const user=userEvent.setup();mount(<Tunnels/>);await user.click(await screen.findByRole("tab",{name:"Серверы"}));await user.click(await screen.findByRole("button",{name:"Открыть"}));
  const editor=screen.getByRole("dialog",{name:"Туннель: wg_office · WireGuard · Сервер"});
  expect(editor.querySelector("input, select, textarea")).toBeNull();
  // The peers tab is available right in view mode, without entering edit mode.
  expect(within(editor).queryByRole("tab",{name:"Пиры"})).toBeInTheDocument();
  await user.click(within(editor).getByRole("button",{name:"Изменить"}));
  await user.click(within(editor).getByRole("tab",{name:"Пиры"}));
  await user.click(within(editor).getByRole("button",{name:"Изменить"}));
  const peer=screen.getByRole("dialog",{name:"Пир: alina_laptop"});
  await user.click(within(peer).getByRole("button",{name:"Сгенерировать PSK"}));await waitFor(()=>expect(within(peer).getByLabelText("Preshared key")).toHaveValue("p".repeat(44)));expect(fetch).toHaveBeenCalledWith("/api/keygen/peer",expect.objectContaining({method:"POST",body:"{}"}));
});
it("exports aliases in the selected format",async()=>{
  const fetch=setup(emptyConfiguration,(path)=>path==="/api/aliases/export"?new Response("[]",{headers:{"Content-Type":"application/json"}}):new Response("{}"));
  Object.defineProperty(URL,"createObjectURL",{configurable:true,value:vi.fn(()=>"blob:aliases")});vi.spyOn(HTMLAnchorElement.prototype,"click").mockImplementation(()=>{});const user=userEvent.setup();mount(<Firewall/>);await user.click(screen.getByRole("tab",{name:"Псевдонимы"}));await user.click(screen.getByRole("button",{name:"Экспорт"}));await waitFor(()=>expect(fetch).toHaveBeenCalledWith("/api/aliases/export",expect.objectContaining({method:"POST",body:JSON.stringify({format:"json",names:null})})));
});
it("renders and validates the ping host field",async()=>{
  setup(emptyConfiguration);mount(<Maintenance/>);await userEvent.click(screen.getByRole("tab",{name:"Диагностика"}));const host=screen.getAllByLabelText("Узел")[0];expect(host).toHaveAttribute("aria-invalid","true");expect(screen.getByRole("button",{name:"Ping"})).toBeDisabled();
});
it("connects the node to the master from the authenticated maintenance UI without retaining the token",async()=>{
  const token="A".repeat(43);
  let status={credential_installed:false,credential_state:"not_installed",publication_state:"absent"};
  const fetch=setup(emptyConfiguration,(path,init)=>{
    if(path==="/api/host/master-bridge"&&!init?.method)return new Response(JSON.stringify(status));
    if(path==="/api/host/master-bridge"&&init?.method==="POST"){
      expect(JSON.parse(String(init.body))).toEqual({token,hostname:"entry.vell-serv.xyz",source_ip:"85.209.159.130"});
      status={credential_installed:true,credential_state:"pending_verification",publication_state:"configured_on_disk"};
      return new Response(JSON.stringify(status));
    }
    return new Response("{}");
  });
  render(<MemoryRouter initialEntries={["/maintenance?tab=master"]}><App/></MemoryRouter>);
  const user=userEvent.setup();
  await screen.findByText("admin");
  expect(await screen.findByText(/Токен ещё не установлен/)).toBeVisible();
  expect(screen.getByRole("button",{name:"Сохранить и подключить"})).toBeEnabled();
  await user.type(screen.getByLabelText(/Токен из мастер-портала/),token);
  await user.type(screen.getByLabelText(/Домен этой панели/),"entry.vell-serv.xyz");
  await user.type(screen.getByLabelText(/Исходящий IP мастера/),"85.209.159.130");
  await user.click(screen.getByRole("button",{name:"Сохранить и подключить"}));
  expect(await screen.findByText(/Ожидается подтверждение мастера/)).toBeVisible();
  expect(screen.getByLabelText(/Токен из мастер-портала/)).toHaveValue("");
  expect(screen.queryByText(token)).toBeNull();
  expect(fetch).toHaveBeenCalledWith("/api/host/master-bridge",expect.objectContaining({method:"POST",body:JSON.stringify({token,hostname:"entry.vell-serv.xyz",source_ip:"85.209.159.130"})}));
});

it("shows verified master connectivity and hides the onboarding token field",async()=>{
  setup(emptyConfiguration,(path)=>path==="/api/host/master-bridge"
    ?new Response(JSON.stringify({credential_installed:true,credential_state:"verified",publication_state:"configured_on_disk"}))
    :new Response("{}"));
  render(<MemoryRouter initialEntries={["/maintenance?tab=master"]}><App/></MemoryRouter>);
  await screen.findByText("admin");
  expect(await screen.findByText(/Мастер подтвердил токен/)).toBeVisible();
  expect(screen.queryByLabelText(/Токен из мастер-портала/)).toBeNull();
});
it("explains a rejected master token and retains it only in the editable form for retry",async()=>{
  const token="B".repeat(43);
  setup(emptyConfiguration,(path,init)=>{
    if(path==="/api/host/master-bridge"&&!init?.method)return new Response(JSON.stringify({credential_installed:false,credential_state:"not_installed",publication_state:"absent"}));
    if(path==="/api/host/master-bridge"&&init?.method==="POST")return new Response(JSON.stringify({code:"request.invalid",message:"request.invalid",details:[{path:["body","token"],type:"value_error",message:""}]}),{status:422});
    return new Response("{}");
  });
  render(<MemoryRouter initialEntries={["/maintenance?tab=master"]}><App/></MemoryRouter>);
  const user=userEvent.setup();
  await screen.findByText(/Токен ещё не установлен/);
  await user.type(screen.getByLabelText(/Токен из мастер-портала/),token);
  await user.type(screen.getByLabelText(/Домен этой панели/),"entry.vell-serv.xyz");
  await user.type(screen.getByLabelText(/Исходящий IP мастера/),"85.209.159.130");
  await user.click(screen.getByRole("button",{name:"Сохранить и подключить"}));
  expect(await screen.findByText(/Мастер не принял токен\. Проверьте поле ниже/)).toBeVisible();
  const tokenField = screen.getByLabelText(/Токен из мастер-портала/);
  expect(tokenField).toHaveValue(token);
  expect(tokenField).toHaveAttribute("autocomplete", "off");
  expect(tokenField).toHaveAttribute("aria-invalid", "true");
  expect(screen.getByText(/Убедитесь, что он выдан для этой ноды/)).toBeVisible();
  expect(document.activeElement).toBe(tokenField);
});
it("marks and focuses the master IP field when the node rejects its format",async()=>{
  const token="C".repeat(43);
  setup(emptyConfiguration,(path,init)=>{
    if(path==="/api/host/master-bridge"&&!init?.method)return new Response(JSON.stringify({credential_installed:false,credential_state:"not_installed",publication_state:"absent"}));
    if(path==="/api/host/master-bridge"&&init?.method==="POST")return new Response(JSON.stringify({code:"request.invalid",message:"request.invalid",details:[{path:["body","source_ip"],type:"value_error",message:""}]}),{status:422});
    return new Response("{}");
  });
  render(<MemoryRouter initialEntries={["/maintenance?tab=master"]}><App/></MemoryRouter>);
  const user=userEvent.setup();
  await screen.findByText(/Токен ещё не установлен/);
  await user.type(screen.getByLabelText(/Токен из мастер-портала/),token);
  await user.type(screen.getByLabelText(/Домен этой панели/),"entry.vell-serv.xyz");
  await user.type(screen.getByLabelText(/Исходящий IP мастера/),"not-an-ip");
  await user.click(screen.getByRole("button",{name:"Сохранить и подключить"}));
  expect(await screen.findByText(/Адрес мастера не принят/)).toBeVisible();
  const sourceIpField=screen.getByLabelText(/Исходящий IP мастера/);
  expect(sourceIpField).toHaveAttribute("aria-invalid","true");
  expect(screen.getByText(/без порта и маски сети/)).toBeVisible();
  expect(document.activeElement).toBe(sourceIpField);
});
function Location() { const { pathname, search } = useLocation(); return <output data-testid="location">{pathname}{search}</output>; }
it("keeps the bare backup URL and deep-links diagnostic and release tabs",async()=>{
  setup(emptyConfiguration);
  render(<MemoryRouter initialEntries={["/maintenance"]}><RouterProvider><Maintenance/><Location/></RouterProvider></MemoryRouter>);
  const user=userEvent.setup();
  expect(screen.getByTestId("location")).toHaveTextContent("/maintenance");
  expect(screen.getByText(/Импорт подготавливает изменения/)).toBeVisible();
  expect(screen.queryByRole("button",{name:"Ping"})).toBeNull();
  await user.click(screen.getByRole("tab",{name:"Диагностика"}));
  expect(screen.getByTestId("location")).toHaveTextContent("/maintenance?tab=diagnostics");
  await user.click(screen.getByRole("tab",{name:"Выпуск установки"}));
  expect(screen.getByTestId("location")).toHaveTextContent("/maintenance?tab=release");
  await user.click(screen.getByRole("tab",{name:"Резервные копии"}));
  expect(screen.getByTestId("location")).toHaveTextContent("/maintenance");
});
it("distinguishes counter failure from a genuinely empty result",async()=>{
  const fetch=setup(emptyConfiguration,(path)=>path==="/api/diag/rules-counters"?new Response(JSON.stringify({detail:"Ошибка счётчиков"}),{status:503}):new Response("{}"));
  render(<MemoryRouter initialEntries={["/maintenance?tab=diagnostics"]}><App/></MemoryRouter>);
  await waitFor(()=>expect(fetch.mock.calls.some(([path])=>path==="/api/diag/rules-counters")).toBe(true));
  expect(await screen.findByText(/Ошибка счётчиков|503|rules-counters/)).toBeVisible();
  expect(screen.queryByText("Нет данных счётчиков")).toBeNull();
});
it("shows a genuine empty counters result without an error",async()=>{
  setup(emptyConfiguration,(path)=>path==="/api/diag/rules-counters"?new Response("{}"):new Response("{}"));
  render(<MemoryRouter initialEntries={["/maintenance?tab=diagnostics"]}><App/></MemoryRouter>);
  expect(await screen.findByText("Нет данных счётчиков")).toBeVisible();
});

it("renders the maintenance screen through its route",async()=>{
  setup(emptyConfiguration);render(<MemoryRouter initialEntries={["/maintenance"]}><App/></MemoryRouter>);expect(await screen.findByRole("heading",{name:"Обслуживание",level:1})).toBeVisible();
});
it("shows the generated tunnel port rule on the WAN firewall tab", async () => {
  setup({
    ...sampleConfiguration,
    interfaces: [
      {
        name: "eth0",
        type: "physical",
        zone: "wan",
        description: null,
        addressing: "static",
        addresses: ["203.0.113.1/24"],
        parent: null,
        vlan_id: null,
        members: [],
      },
    ],
  });
  mount(<Firewall />);
  expect(await screen.findByText(/udp\/51820/)).toBeVisible();
});
it("warns that backup import needs a free draft and does not activate host config",async()=>{
  setup(emptyConfiguration);mount(<Maintenance/>);
  expect(await screen.findByText(/Перед импортом отмените текущие неприменённые изменения/)).toBeVisible();
  expect(screen.getByText(/Импорт подготавливает изменения, но не применяет конфигурацию/)).toBeVisible();
});
it("imports backup into a draft without applying it",async()=>{
  let imported=false;
  const fetch=vi.fn(async(path:string)=>new Response(JSON.stringify(
    path==="/api/versions"?[{id:imported?2:1,status:imported?"draft":"confirmed",configuration:emptyConfiguration}]:
    path==="/api/auth/me"?{id:1,username:"admin",role:"admin"}:
    path==="/api/apply/status"?null:
    path==="/api/backup/restore"?(imported=true,{restored:1,skipped:1}):{},
  )));
  vi.stubGlobal("fetch",fetch);
  render(<MemoryRouter initialEntries={["/maintenance"]}><App/></MemoryRouter>);
  await screen.findByText("admin");
  const file=new File(["{}"],"backup.json",{type:"application/json"});
  Object.defineProperty(file,"text",{value:async()=>JSON.stringify({schema_version:1,versions:[{},{}],users:[]})});
  await userEvent.upload(screen.getByRole("button",{name:"Выбрать файл импорта"}).querySelector("input")!,file);
  await userEvent.click(await screen.findByRole("checkbox",{name:/Разрешить пропуск записей без секретов/}));
  await userEvent.click(await screen.findByRole("button",{name:"Подготовить восстановление"}));
  expect(await screen.findByText(/Подготовлены изменения из последней версии; пропущено версий: 1/)).toBeVisible();
  for (const link of screen.getAllByRole("link",{name:"Проверить изменения"}))
    expect(link).toHaveAttribute("href","/apply");
  expect(fetch).toHaveBeenCalledWith("/api/backup/restore",expect.objectContaining({
    method:"POST",body:expect.stringContaining('"allow_partial":true'),
  }));
  expect(fetch.mock.calls.some(([path])=>path==="/api/apply")).toBe(false);
});

const RELEASE_COMMIT = "a".repeat(40);
const CURRENT_COMMIT = "b".repeat(40);
function updateStatus(update_available=false, extra:Record<string,unknown>={}) {
  return {configured:true,manifest_url:"https://example.invalid/release.json",
    current:{commit:CURRENT_COMMIT,semver:"0.1.0",installed_at:"2026-10-06T00:00:00Z",source:"iso"},
    available:{commit:RELEASE_COMMIT,semver:"0.2.0"},update_available,running:false,last:null,error:null,...extra};
}
function adminExtras(status:unknown) {
  return (path:string) => path==="/api/auth/me"
    ? new Response(JSON.stringify({id:1,username:"admin",role:"admin"}))
    : path==="/api/apply/status" ? new Response("null")
    : path==="/api/update" ? new Response(JSON.stringify(status)) : new Response("{}");
}
async function openMaintenance() {
  render(<MemoryRouter initialEntries={["/maintenance?tab=release"]}><App/></MemoryRouter>);
  await screen.findByText("admin");
  const check=await screen.findByRole("button",{name:"Проверить выпуск"});
  await waitFor(()=>expect(check).toBeEnabled());
  return check;
}

it("checks the release manifest and offers the available update",async()=>{
  setup(emptyConfiguration, adminExtras(updateStatus(true)));
  const user=userEvent.setup();
  const check=await openMaintenance();
  await user.click(check);
  expect(await screen.findByText("Доступен новый выпуск")).toBeVisible();
  expect(screen.getByRole("button",{name:"Установить выпуск"})).toBeEnabled();
  expect(screen.getByText(`0.2.0 · ${RELEASE_COMMIT}`)).toBeVisible();
});

it("does not install the release when confirmation is dismissed",async()=>{
  const fetch=setup(emptyConfiguration, adminExtras(updateStatus(true)));
  const user=userEvent.setup();
  const check=await openMaintenance();
  await user.click(check);
  await user.click(await screen.findByRole("button",{name:"Установить выпуск"}));
  expect(screen.getByRole("dialog")).toHaveTextContent("потребуется войти заново");
  await user.click(screen.getByRole("button",{name:"Отмена"}));
  expect(fetch.mock.calls.some(([path,init])=>path==="/api/update"&&(init as RequestInit|undefined)?.method==="POST")).toBe(false);
});

it("installs the pinned release commit after confirmation",async()=>{
  const fetch=setup(emptyConfiguration, adminExtras(updateStatus(true)));
  const user=userEvent.setup();
  const check=await openMaintenance();
  await user.click(check);
  await user.click(await screen.findByRole("button",{name:"Установить выпуск"}));
  await user.click(screen.getByRole("dialog").querySelector("button:last-child")!);
  await waitFor(()=>expect(fetch).toHaveBeenCalledWith("/api/update",expect.objectContaining({method:"POST",body:JSON.stringify({release:RELEASE_COMMIT})})));
});

it("shows that no update is available",async()=>{
  setup(emptyConfiguration, adminExtras(updateStatus(false)));
  const user=userEvent.setup();
  const check=await openMaintenance();
  await user.click(check);
  expect(await screen.findByText("Установлен актуальный выпуск")).toBeVisible();
  expect(screen.queryByRole("button",{name:"Установить выпуск"})).toBeNull();
});

it("binds a custom panel domain beside the reserve and clears it",async()=>{
  let current={interface:"eth0",mac:"02:00:00:00:00:01",address:"92.51.36.131/24",
    mode:"single-uplink",hostname:"92.51.36.131.nip.io",custom_hostname:null as string|null,path_prefix:null};
  const fetch=vi.fn(async(path:string,init?:RequestInit)=>{
    if(path==="/api/auth/me")return new Response(JSON.stringify({id:1,username:"admin",role:"admin"}));
    if(path==="/api/versions")return new Response(JSON.stringify([{id:1,status:"draft",configuration:emptyConfiguration}]));
    if(path==="/api/apply/status")return new Response("null");
    if(path==="/api/host/management")return new Response(JSON.stringify(current));
    if(path==="/api/host/panel-domain"){const body=JSON.parse(String(init?.body));current={...current,custom_hostname:body.hostname};return new Response(JSON.stringify(current));}
    return new Response("{}");
  });
  vi.stubGlobal("fetch",fetch);
  render(<MemoryRouter initialEntries={["/maintenance?tab=domain"]}><App/></MemoryRouter>);
  const user=userEvent.setup();
  await screen.findByText("admin");
  // The reserve address is shown and kept; the custom field starts empty.
  expect(await screen.findByText("92.51.36.131.nip.io")).toBeVisible();
  await user.type(screen.getByLabelText("Свой домен"),"rg3.poshl9k.ru");
  await user.click(screen.getByRole("button",{name:"Привязать домен"}));
  await waitFor(()=>expect(fetch).toHaveBeenCalledWith("/api/host/panel-domain",expect.objectContaining({method:"PUT",body:JSON.stringify({hostname:"rg3.poshl9k.ru"})})));
  expect((await screen.findAllByText("rg3.poshl9k.ru")).length).toBeGreaterThan(0);
  await user.click(screen.getByRole("button",{name:"Убрать свой домен"}));
  await waitFor(()=>expect(fetch).toHaveBeenCalledWith("/api/host/panel-domain",expect.objectContaining({method:"PUT",body:JSON.stringify({hostname:null})})));
});

it("renews the published master route without re-entering the token",async()=>{
  let status={credential_installed:true,credential_state:"verified",publication_state:"drift"};
  const fetch=setup(emptyConfiguration,(path,init)=>{
    if(path==="/api/host/master-bridge"&&!init?.method)return new Response(JSON.stringify(status));
    if(path==="/api/host/master-bridge/publication"&&init?.method==="PUT"){
      expect(JSON.parse(String(init.body))).toEqual({hostname:"entry.vell-serv.xyz",source_ip:"48.103.254.105"});
      status={credential_installed:true,credential_state:"verified",publication_state:"configured_on_disk"};
      return new Response(JSON.stringify(status));
    }
    return new Response("{}");
  });
  render(<MemoryRouter initialEntries={["/maintenance?tab=master"]}><App/></MemoryRouter>);
  const user=userEvent.setup();
  await screen.findByText("admin");
  expect(await screen.findByText(/Мастер подтвердил токен/)).toBeVisible();
  expect(screen.queryByLabelText(/Токен из мастер-портала/)).toBeNull();
  await user.type(screen.getByLabelText(/Домен этой панели/),"entry.vell-serv.xyz");
  await user.type(screen.getByLabelText(/Исходящий IP мастера/),"48.103.254.105");
  await user.click(screen.getByRole("button",{name:"Обновить маршрут"}));
  await waitFor(()=>expect(fetch).toHaveBeenCalledWith("/api/host/master-bridge/publication",expect.objectContaining({method:"PUT",body:JSON.stringify({hostname:"entry.vell-serv.xyz",source_ip:"48.103.254.105"})})));
  expect(await screen.findByText(/мастер принимается с нового адреса/)).toBeVisible();
});
