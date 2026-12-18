use crate::handle::{bool_ok, OwnedHandle};
use jjh_domain::{DomainError, ErrorCode};
use std::mem::{size_of, zeroed};
use windows_sys::Win32::Foundation::{GetLastError, BOOL, ERROR_MORE_DATA};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JobObjectBasicProcessIdList,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_BASIC_PROCESS_ID_LIST, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

const MAX_JOB_PID_CAPACITY: usize = 16384;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobProcessQuery {
    pub pids: Vec<u32>,
    pub assigned_processes: usize,
    pub expansion_events: Vec<usize>,
}

#[derive(Debug)]
pub struct JobObject {
    handle: OwnedHandle,
}

impl JobObject {
    /// Creates an anonymous, non-inheritable Job Object configured with KILL_ON_JOB_CLOSE.
    pub fn create_kill_on_close() -> Result<Self, DomainError> {
        let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if raw.is_null() {
            let err = unsafe { GetLastError() };
            return Err(DomainError::with_win32(
                ErrorCode::JobCreationFailed,
                "CreateJobObjectW failed",
                err,
            ));
        }
        let handle = OwnedHandle::from_raw(raw)?;
        handle.set_inheritable(false)?;
        if handle.is_inheritable()? {
            return Err(DomainError::new(
                ErrorCode::HandleInheritanceLeak,
                "Job handle remained inheritable after clearing HANDLE_FLAG_INHERIT",
            ));
        }

        let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                handle.as_raw(),
                JobObjectExtendedLimitInformation,
                (&raw const ext).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(DomainError::with_win32(
                ErrorCode::JobLimitConfigFailed,
                "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed",
                err,
            ));
        }

        let job = Self { handle };
        if !job.verify_kill_on_close_enabled()? {
            return Err(DomainError::new(
                ErrorCode::JobLimitConfigFailed,
                "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE verification readback failed",
            ));
        }
        Ok(job)
    }

    pub fn handle(&self) -> &OwnedHandle {
        &self.handle
    }

    pub fn verify_kill_on_close_enabled(&self) -> Result<bool, DomainError> {
        let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        let mut ret_len: u32 = 0;
        let ok = unsafe {
            QueryInformationJobObject(
                self.handle.as_raw(),
                JobObjectExtendedLimitInformation,
                (&raw mut ext).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                &mut ret_len,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(DomainError::with_win32(
                ErrorCode::JobLimitConfigFailed,
                "QueryInformationJobObject(ExtendedLimit) failed",
                err,
            ));
        }
        Ok((ext.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) != 0)
    }

    pub fn assign_process(&self, process_handle: &OwnedHandle) -> Result<(), DomainError> {
        let ok = unsafe { AssignProcessToJobObject(self.handle.as_raw(), process_handle.as_raw()) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(DomainError::with_win32(
                ErrorCode::JobAssignmentFailed,
                "AssignProcessToJobObject failed",
                err,
            ));
        }
        Ok(())
    }

    pub fn is_process_in_job(&self, process_handle: &OwnedHandle) -> Result<bool, DomainError> {
        let mut res: BOOL = 0;
        let ok = unsafe { IsProcessInJob(process_handle.as_raw(), self.handle.as_raw(), &mut res) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(DomainError::with_win32(
                ErrorCode::NotInJobAfterAssign,
                "IsProcessInJob failed",
                err,
            ));
        }
        Ok(bool_ok(res))
    }

    pub fn is_current_process_in_any_job() -> Result<bool, DomainError> {
        let mut res: BOOL = 0;
        let ok = unsafe { IsProcessInJob(GetCurrentProcess(), std::ptr::null_mut(), &mut res) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(DomainError::with_win32(
                ErrorCode::Win32Error,
                "IsProcessInJob(current, NULL) failed",
                err,
            ));
        }
        Ok(bool_ok(res))
    }

    /// Queries JobObjectBasicProcessIdList with automatic buffer expansion on ERROR_MORE_DATA.
    pub fn query_process_ids(
        &self,
        initial_capacity: usize,
    ) -> Result<JobProcessQuery, DomainError> {
        let mut cap = initial_capacity.clamp(1, MAX_JOB_PID_CAPACITY);
        let mut expansion_events = Vec::new();
        let header_size = size_of::<JOBOBJECT_BASIC_PROCESS_ID_LIST>();

        loop {
            let extra_pids = cap.saturating_sub(1);
            let total_bytes = header_size + extra_pids * size_of::<usize>();
            let mut buf = vec![0u8; total_bytes];
            let mut ret_len: u32 = 0;

            let ok = unsafe {
                QueryInformationJobObject(
                    self.handle.as_raw(),
                    JobObjectBasicProcessIdList,
                    buf.as_mut_ptr().cast(),
                    total_bytes as u32,
                    &mut ret_len,
                )
            };

            let list = unsafe { &*(buf.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>()) };
            if ok != 0 {
                let count = list.NumberOfProcessIdsInList as usize;
                let assigned = list.NumberOfAssignedProcesses as usize;
                let base_ptr = (&raw const list.ProcessIdList).cast::<usize>();
                let mut pids = Vec::with_capacity(count);
                for idx in 0..count {
                    let val = unsafe { std::ptr::read_unaligned(base_ptr.add(idx)) };
                    if val > 0 {
                        pids.push(val as u32);
                    }
                }
                return Ok(JobProcessQuery {
                    pids,
                    assigned_processes: assigned,
                    expansion_events,
                });
            }

            let err = unsafe { GetLastError() };
            if err == ERROR_MORE_DATA {
                let needed = (list.NumberOfAssignedProcesses as usize).max(cap * 2);
                let next_cap = needed.saturating_add(4).min(MAX_JOB_PID_CAPACITY);
                if next_cap <= cap {
                    return Err(DomainError::with_win32(
                        ErrorCode::Win32Error,
                        format!("JobObjectBasicProcessIdList exceeded max capacity {MAX_JOB_PID_CAPACITY}"),
                        err,
                    ));
                }
                cap = next_cap;
                expansion_events.push(cap);
                continue;
            }

            return Err(DomainError::with_win32(
                ErrorCode::Win32Error,
                "QueryInformationJobObject(BasicProcessIdList) failed",
                err,
            ));
        }
    }

    /// Emergency termination ONLY; never called for WM_CLOSE graceful close paths.
    pub fn terminate_all(&self, exit_code: u32) -> Result<(), DomainError> {
        let ok = unsafe { TerminateJobObject(self.handle.as_raw(), exit_code) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(DomainError::with_win32(
                ErrorCode::Win32Error,
                "TerminateJobObject failed",
                err,
            ));
        }
        Ok(())
    }
}
