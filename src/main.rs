use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use bd_fep::config::SessionConfig;
use bd_fep::coordinator::EpochInput;
use bd_fep::datagram_evaluation::{DatagramEvaluationOptions, run_datagram_evaluation};
use bd_fep::endpoint::ApplicationInput;
use bd_fep::evaluation::{
    ConformanceOptions, EXECUTABLE_SOURCE_HASH_SCOPE, EvaluationOptions,
    executable_source_tree_sha256, run_conformance, run_evaluation,
};
use bd_fep::mitm::{BidirectionalMitmConfig, DirectionMitmConfig, EpochMitmPlan, Mutation};
use bd_fep::tcp::{
    CaptureCleanupOutcome, CaptureCommandError, PcapAnalysisConfig, PktmonCapturePlan,
    PktmonCapturedTrialError, PlainTcpBaselineConfig, Section9TcpSuiteOptions, TcpDataPorts,
    TcpTrialOptions, analyze_capture, run_pktmon_captured_tcp_trial, run_plain_tcp_baseline,
    run_section9_tcp_suite, run_tcp_trial_with_options,
};
use bd_fep::timed::{TimedTrialConfig, run_timed_trial};
use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};

#[derive(Debug, Parser)]
#[command(
    name = "bd-fep",
    version,
    about = "BD-FEP reference implementation and evaluation harness"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run authoritative deterministic protocol conformance.
    Conformance {
        #[arg(long, default_value = "all")]
        suite: String,
        #[arg(long, default_value = "evaluation/default.json")]
        profile: PathBuf,
        #[arg(long, default_value = "results/runs/conformance")]
        output: PathBuf,
        #[arg(long)]
        quick: bool,
        #[arg(long)]
        active_repetitions: Option<u32>,
    },
    /// Run deterministic, passive, and in-memory performance evaluation.
    Evaluate {
        #[arg(long, default_value = "evaluation/default.json")]
        profile: PathBuf,
        #[arg(long, default_value = "results/runs/full")]
        output: PathBuf,
        #[arg(long)]
        quick: bool,
        #[arg(long)]
        active_repetitions: Option<u32>,
    },
    /// Run datagram conformance, active, passive, performance, and UDP-loopback evaluation.
    Datagram {
        #[arg(long, default_value = "evaluation/default.json")]
        profile: PathBuf,
        #[arg(long, default_value = "results/runs/datagram")]
        output: PathBuf,
        #[arg(long)]
        quick: bool,
        #[arg(long)]
        active_repetitions: Option<u32>,
    },
    /// Run real loopback TCP experiments.
    Tcp {
        #[arg(long, default_value = "evaluation/default.json")]
        profile: PathBuf,
        #[arg(long, default_value = "results/runs/tcp")]
        output: PathBuf,
        #[arg(long, value_enum, default_value_t = TcpMode::Full)]
        mode: TcpMode,
        /// Both fixed ports must be supplied together. Use these for PktMon.
        #[arg(long)]
        proxy_a_port: Option<u16>,
        #[arg(long)]
        proxy_b_port: Option<u16>,
    },
    /// Capture one fixed-port TCP trial with PktMon, convert it to PCAPNG,
    /// analyze the packets, and attach segment evidence to the logical trace.
    TcpCapture {
        #[arg(long, default_value = "evaluation/default.json")]
        profile: PathBuf,
        #[arg(long, default_value = "results/runs/tcp-capture")]
        output: PathBuf,
        #[arg(long, value_enum, default_value_t = TcpCaptureMode::Identity)]
        mode: TcpCaptureMode,
        #[arg(long, default_value_t = 48_180)]
        proxy_a_port: u16,
        #[arg(long, default_value_t = 48_181)]
        proxy_b_port: u16,
        #[arg(long)]
        component_id: Option<u32>,
    },
    /// Run independently timed endpoint tasks as systems experiments.
    Timed {
        #[arg(long, default_value = "evaluation/default.json")]
        profile: PathBuf,
        #[arg(long, default_value = "results/runs/timed")]
        output: PathBuf,
        #[arg(long, default_value_t = 10)]
        epochs: u64,
        #[arg(long, default_value_t = 30)]
        repetitions: u32,
        /// Override the profile's public epoch duration in milliseconds.
        #[arg(long)]
        epoch_duration_ms: Option<u64>,
        #[arg(long)]
        quick: bool,
    },
    /// Run load, schedule, and datagram close-loss parameter sweeps.
    Sweeps {
        #[arg(long, default_value = "evaluation/default.json")]
        profile: PathBuf,
        #[arg(long, default_value = "results/runs/sweeps")]
        output: PathBuf,
        #[arg(long)]
        quick: bool,
    },
    /// Analyze an existing PCAP or PCAPNG without using packet boundaries as
    /// protocol boundaries.
    AnalyzePcap {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        proxy_a_port: u16,
        #[arg(long)]
        proxy_b_port: u16,
        #[arg(long, default_value_t = 1_000_000)]
        dedup_window_ns: u64,
        #[arg(long, default_value_t = true)]
        deduplicate: bool,
    },
    /// Write the exact elevated PktMon command plan for fixed data ports.
    PktmonPlan {
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        proxy_a_port: u16,
        #[arg(long)]
        proxy_b_port: u16,
        #[arg(long)]
        etl: PathBuf,
        #[arg(long)]
        pcapng: PathBuf,
        #[arg(long)]
        component_id: Option<u32>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum TcpMode {
    Full,
    Section9,
    Identity,
    Close,
    LengthAttacks,
    Baseline,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum TcpCaptureMode {
    Identity,
    Close,
    SingleBitFlip,
}

#[derive(Debug, Serialize)]
struct TcpActivePair<T> {
    id: String,
    seed: u64,
    expected_classification: String,
    control: T,
    mutated: T,
}

#[derive(Debug, Serialize)]
struct TcpFullSummary {
    plain_tcp_file: Option<String>,
    section9_file: Option<String>,
    identity_file: Option<String>,
    close_file: Option<String>,
    length_attack_file: Option<String>,
    requested_fixed_ports: Option<TcpDataPorts>,
    identity_ports: Option<TcpDataPorts>,
    close_ports: Option<TcpDataPorts>,
    port_accounting_note: String,
    evidentiary_role: String,
}

#[derive(Debug, Serialize)]
struct TimedBatchSummary {
    repetitions: u32,
    epochs_per_trial: u64,
    deadline_misses_a: usize,
    deadline_misses_b: usize,
    skew_violations_a: usize,
    skew_violations_b: usize,
    overruns_a: usize,
    overruns_b: usize,
    oracle_failures: usize,
    interpretation: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Conformance {
            suite,
            profile,
            output,
            quick,
            active_repetitions,
        } => {
            if suite != "all" {
                bail!("the implemented conformance suite selector is `all`, got `{suite}`");
            }
            let session = load_session(&profile)?;
            let mut options = if quick {
                ConformanceOptions::quick(output)
            } else {
                ConformanceOptions {
                    output_dir: output,
                    ..ConformanceOptions::default()
                }
            };
            options.session = session;
            if let Some(repetitions) = active_repetitions {
                options.active_repetitions = repetitions;
            }
            let summary = run_conformance(&options)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "run_id": summary.run_id,
                    "artifact_dir": summary.artifact_dir,
                    "scenario_trials": summary.scenario_trials,
                    "assertions_total": summary.assertions_total,
                    "assertions_failed": summary.assertions_failed,
                    "all_protocol_assertions_passed": summary.all_protocol_assertions_passed,
                }))?
            );
            if !summary.all_protocol_assertions_passed {
                bail!("one or more protocol conformance assertions failed");
            }
        }
        Command::Evaluate {
            profile,
            output,
            quick,
            active_repetitions,
        } => {
            let session = load_session(&profile)?;
            let mut options = if quick {
                EvaluationOptions::quick(output)
            } else {
                EvaluationOptions {
                    conformance: ConformanceOptions {
                        output_dir: output,
                        ..ConformanceOptions::default()
                    },
                    ..EvaluationOptions::default()
                }
            };
            options.conformance.session = session;
            if let Some(repetitions) = active_repetitions {
                options.conformance.active_repetitions = repetitions;
            }
            let summary = run_evaluation(&options)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "run_id": summary.conformance.run_id,
                    "artifact_dir": summary.conformance.artifact_dir,
                    "scenario_trials": summary.conformance.scenario_trials,
                    "assertions_total": summary.conformance.assertions_total,
                    "assertions_failed": summary.conformance.assertions_failed,
                    "performance_samples": summary.performance.len(),
                    "all_protocol_assertions_passed": summary.conformance.all_protocol_assertions_passed,
                }))?
            );
            if !summary.conformance.all_protocol_assertions_passed {
                bail!("one or more protocol evaluation assertions failed");
            }
        }
        Command::Datagram {
            profile,
            output,
            quick,
            active_repetitions,
        } => {
            let session = load_session(&profile)?;
            let mut options = if quick {
                DatagramEvaluationOptions::quick(session, output)
            } else {
                DatagramEvaluationOptions::full(session, output)
            };
            if let Some(repetitions) = active_repetitions {
                options.active_repetitions = repetitions;
            }
            let summary = run_datagram_evaluation(&options)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "artifact_dir": options.output_dir,
                    "assertions_total": summary.conformance.assertions_total,
                    "assertions_failed": summary.conformance.assertions_failed,
                    "active_trials": summary.conformance.active_trials,
                    "all_protocol_assertions_passed": summary.all_protocol_assertions_passed,
                }))?
            );
            if !summary.all_protocol_assertions_passed {
                bail!("one or more datagram evaluation assertions failed");
            }
        }
        Command::Tcp {
            profile,
            output,
            mode,
            proxy_a_port,
            proxy_b_port,
        } => {
            let session = load_session(&profile)?;
            let trial_options = tcp_options(proxy_a_port, proxy_b_port)?;
            let summary = run_tcp_command(session.clone(), &output, mode, trial_options).await?;
            write_pretty(output.join("summary.json"), &summary)?;
            write_harness_manifest(
                &output,
                "tcp_loopback",
                &session,
                json!({
                    "mode": format!("{mode:?}").to_lowercase(),
                    "profile": profile,
                    "control_traffic_measured": false,
                    "packet_boundaries_define_protocol_boundaries": false,
                }),
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Command::TcpCapture {
            profile,
            output,
            mode,
            proxy_a_port,
            proxy_b_port,
            component_id,
        } => {
            let session = load_session(&profile)?;
            run_tcp_capture_command(
                session,
                &output,
                mode,
                proxy_a_port,
                proxy_b_port,
                component_id,
            )
            .await?;
        }
        Command::Timed {
            profile,
            output,
            epochs,
            repetitions,
            epoch_duration_ms,
            quick,
        } => {
            let mut session = load_session(&profile)?;
            if let Some(duration) = epoch_duration_ms {
                if duration == 0 {
                    bail!("--epoch-duration-ms must be positive");
                }
                session.timed_epoch_duration_ms = duration;
            }
            let actual_repetitions = if quick {
                repetitions.min(2)
            } else {
                repetitions
            };
            let actual_epochs = if quick { epochs.min(4) } else { epochs };
            let summary =
                run_timed_batch(session.clone(), &output, actual_epochs, actual_repetitions)
                    .await?;
            write_harness_manifest(
                &output,
                "timed_tcp_loopback",
                &session,
                json!({
                    "profile": profile,
                    "requested_epochs": epochs,
                    "requested_repetitions": repetitions,
                    "actual_epochs": actual_epochs,
                    "actual_repetitions": actual_repetitions,
                    "epoch_duration_ms_override": epoch_duration_ms,
                    "quick": quick,
                    "timing_semantics": "implementation_diagnostic_only_not_normative_protocol_time",
                    "control_traffic_measured": false,
                }),
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            if summary.oracle_failures != 0 {
                bail!("timed implementation diverged from its logical coordinator oracle");
            }
        }
        Command::Sweeps {
            profile,
            output,
            quick,
        } => {
            let session = load_session(&profile)?;
            let options = if quick {
                bd_fep::sweeps::SweepOptions::quick(session.clone(), output.clone())
            } else {
                bd_fep::sweeps::SweepOptions::full(session.clone(), output.clone())
            };
            let summary = bd_fep::sweeps::run_sweeps(&options)?;
            write_harness_manifest(
                &output,
                "parameter_sweeps",
                &session,
                json!({
                    "profile": profile,
                    "quick": quick,
                    "load_sweep_points": summary.load_sweep.len(),
                    "schedule_sweep_points": summary.schedule_sweep.len(),
                    "datagram_close_loss_points": summary.datagram_close_loss.len(),
                }),
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "artifact_dir": output,
                    "assertions_total": summary.assertions_total,
                    "assertions_failed": summary.assertions_failed,
                }))?
            );
            if summary.assertions_failed != 0 {
                bail!(
                    "one or more sweep assertions failed: {:?}",
                    summary.failures
                );
            }
        }
        Command::AnalyzePcap {
            input,
            output,
            proxy_a_port,
            proxy_b_port,
            dedup_window_ns,
            deduplicate,
        } => {
            let analysis = analyze_capture(
                &input,
                &PcapAnalysisConfig {
                    ports: TcpDataPorts {
                        proxy_a_port,
                        proxy_b_port,
                    },
                    deduplicate,
                    dedup_window_ns,
                },
            )?;
            write_pretty(output, &analysis)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "format": analysis.format,
                    "raw_segments": analysis.raw_segments.len(),
                    "retained_segments": analysis.retained_segments.len(),
                    "duplicate_segments_removed": analysis.duplicate_segments_removed,
                    "fin_segments": analysis.tcp_fin_segments,
                    "rst_segments": analysis.tcp_rst_segments,
                }))?
            );
        }
        Command::PktmonPlan {
            output,
            proxy_a_port,
            proxy_b_port,
            etl,
            pcapng,
            component_id,
        } => {
            let plan = PktmonCapturePlan::new(
                TcpDataPorts {
                    proxy_a_port,
                    proxy_b_port,
                },
                etl,
                pcapng,
                component_id,
            )?;
            write_pretty(&output, &plan)?;
            println!("{}", serde_json::to_string_pretty(&plan)?);
        }
    }
    Ok(())
}

fn load_session(path: &Path) -> Result<SessionConfig> {
    let file = File::open(path)
        .with_context(|| format!("could not open evaluation profile {}", path.display()))?;
    let session: SessionConfig = serde_json::from_reader(BufReader::new(file))
        .with_context(|| format!("invalid evaluation profile {}", path.display()))?;
    session.validate().with_context(|| {
        format!(
            "profile {} violates a construction constraint",
            path.display()
        )
    })?;
    Ok(session)
}

fn tcp_options(a: Option<u16>, b: Option<u16>) -> Result<TcpTrialOptions> {
    match (a, b) {
        (None, None) => Ok(TcpTrialOptions::default()),
        (Some(a), Some(b)) => Ok(TcpTrialOptions::fixed(a, b)?),
        _ => bail!("--proxy-a-port and --proxy-b-port must be supplied together"),
    }
}

async fn run_tcp_command(
    session: SessionConfig,
    output: &Path,
    mode: TcpMode,
    trial_options: TcpTrialOptions,
) -> Result<TcpFullSummary> {
    fs::create_dir_all(output)?;
    let fixed_ports = trial_options.planned_capture_ports();
    let mut summary = TcpFullSummary {
        plain_tcp_file: None,
        section9_file: None,
        identity_file: None,
        close_file: None,
        length_attack_file: None,
        requested_fixed_ports: fixed_ports,
        identity_ports: None,
        close_ports: None,
        port_accounting_note:
            "Full and paired suites use per-trial ephemeral ports recorded in each trial topology. These fields are socket topology, not evidence that packet capture succeeded."
                .to_owned(),
        evidentiary_role:
            "TCP loopback and socket/PCAP adapter observations; deterministic conformance remains authoritative."
                .to_owned(),
    };

    if matches!(mode, TcpMode::Full | TcpMode::Baseline) {
        let baseline = run_plain_tcp_baseline(PlainTcpBaselineConfig {
            bytes_per_direction: 1_200,
            repetitions: 100,
            timeout_ms: session.tcp_receive_timeout_ms,
            listener_port: None,
        })
        .await?;
        write_pretty(output.join("plain_tcp_baseline.json"), &baseline)?;
        summary.plain_tcp_file = Some("plain_tcp_baseline.json".to_owned());
    }

    if matches!(mode, TcpMode::Full | TcpMode::Section9) {
        if fixed_ports.is_some() && mode == TcpMode::Full {
            bail!(
                "fixed capture ports are intended for a single identity/close trial; use ephemeral ports for the multi-trial full suite"
            );
        }
        let options = Section9TcpSuiteOptions {
            base_seeds: vec![session.deterministic_seed],
            trial_options: trial_options.clone(),
            ..Section9TcpSuiteOptions::default()
        };
        let suite = run_section9_tcp_suite(session.clone(), options).await?;
        write_pretty(output.join("section9_tcp_suite.json"), &suite)?;
        summary.section9_file = Some("section9_tcp_suite.json".to_owned());
    }

    if matches!(mode, TcpMode::Full | TcpMode::Identity) {
        let mut config = session.clone();
        config.deterministic_seed = derived_seed(session.deterministic_seed, "tcp/identity");
        let trial = run_tcp_trial_with_options(
            config,
            BidirectionalMitmConfig::default(),
            section9_inputs(),
            trial_options.clone(),
        )
        .await?;
        summary.identity_ports = Some(trial.topology.capture_ports());
        write_pretty(output.join("identity_trial.json"), &trial)?;
        summary.identity_file = Some("identity_trial.json".to_owned());
    }

    if matches!(mode, TcpMode::Full | TcpMode::Close) {
        let mut config = session.clone();
        config.deterministic_seed = derived_seed(session.deterministic_seed, "tcp/close");
        let trial = run_tcp_trial_with_options(
            config,
            BidirectionalMitmConfig::default(),
            close_inputs(),
            trial_options.clone(),
        )
        .await?;
        summary.close_ports = Some(trial.topology.capture_ports());
        write_pretty(output.join("simultaneous_close_trial.json"), &trial)?;
        summary.close_file = Some("simultaneous_close_trial.json".to_owned());
    }

    if matches!(mode, TcpMode::Full | TcpMode::LengthAttacks) {
        if fixed_ports.is_some() {
            bail!("length-attack paired suites require ephemeral ports");
        }
        let pairs = run_tcp_length_pairs(&session).await?;
        write_pretty(output.join("length_attack_pairs.json"), &pairs)?;
        summary.length_attack_file = Some("length_attack_pairs.json".to_owned());
    }
    Ok(summary)
}

async fn run_tcp_capture_command(
    mut session: SessionConfig,
    output: &Path,
    mode: TcpCaptureMode,
    proxy_a_port: u16,
    proxy_b_port: u16,
    component_id: Option<u32>,
) -> Result<()> {
    fs::create_dir_all(output)?;
    let ports = TcpDataPorts {
        proxy_a_port,
        proxy_b_port,
    };
    let trial_options = TcpTrialOptions::fixed(proxy_a_port, proxy_b_port)?;
    let capture_plan = PktmonCapturePlan::new(
        ports,
        output.join("capture.etl"),
        output.join("capture.pcapng"),
        component_id,
    )?;
    let analysis_config = PcapAnalysisConfig {
        ports,
        deduplicate: true,
        dedup_window_ns: 1_000_000,
    };
    write_pretty(output.join("capture_plan.json"), &capture_plan)?;

    let (mitm, inputs, label) = match mode {
        TcpCaptureMode::Identity => (
            BidirectionalMitmConfig::default(),
            section9_inputs(),
            "identity",
        ),
        TcpCaptureMode::Close => (BidirectionalMitmConfig::default(), close_inputs(), "close"),
        TcpCaptureMode::SingleBitFlip => {
            let mut mitm = BidirectionalMitmConfig::default();
            mitm.a_to_b.epochs.insert(
                2,
                EpochMitmPlan {
                    mutations: vec![Mutation::FlipBits {
                        bit_offsets: vec![400 * 8],
                    }],
                    delivery: Default::default(),
                },
            );
            (mitm, section9_inputs(), "single-bit-flip")
        }
    };
    session.deterministic_seed =
        derived_seed(session.deterministic_seed, &format!("tcp-capture/{label}"));
    let manifest_session = session.clone();

    match run_pktmon_captured_tcp_trial(
        session,
        mitm,
        inputs,
        trial_options,
        capture_plan,
        analysis_config,
    )
    .await
    {
        Ok(result) => {
            write_pretty(output.join("captured_trial.json"), &result)?;
            let summary = json!({
                "success": true,
                "mode": label,
                "capture_format": result.analysis.format,
                "raw_segments": result.analysis.raw_segments.len(),
                "retained_segments": result.analysis.retained_segments.len(),
                "duplicate_segments_removed": result.analysis.duplicate_segments_removed,
                "tcp_fin_segments": result.analysis.tcp_fin_segments,
                "tcp_rst_segments": result.analysis.tcp_rst_segments,
                "attached_segments": result.attachment.attached_segments,
                "unassigned_segments": result.attachment.unassigned_segments,
                "cross_epoch_segments": result.attachment.cross_epoch_segments,
            });
            write_pretty(output.join("summary.json"), &summary)?;
            write_harness_manifest(
                output,
                "tcp_pktmon_capture",
                &manifest_session,
                json!({
                    "mode": label,
                    "ports": ports,
                    "capture_succeeded": true,
                    "segment_evidence_source": "parsed_pcapng",
                }),
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        Err(error) => {
            let artifact = pktmon_capture_error_artifact(label, &error);
            write_pretty(output.join("capture_failure.json"), &artifact)?;
            write_harness_manifest(
                output,
                "tcp_pktmon_capture",
                &manifest_session,
                json!({
                    "mode": label,
                    "ports": ports,
                    "capture_succeeded": false,
                    "segment_evidence_source": null,
                    "failure_artifact": "capture_failure.json",
                }),
            )?;
            Err(anyhow::anyhow!(
                "captured TCP trial failed; details retained in {}: {error}",
                output.join("capture_failure.json").display()
            ))
        }
    }
}

fn pktmon_capture_error_artifact(
    mode: &str,
    error: &PktmonCapturedTrialError,
) -> serde_json::Value {
    let detail = match error {
        PktmonCapturedTrialError::Validation(error) => json!({
            "stage": "validation",
            "detail": error,
        }),
        PktmonCapturedTrialError::PrepareStart(error) => json!({
            "stage": "prepare_or_start",
            "detail": capture_command_error_artifact(error),
        }),
        PktmonCapturedTrialError::Trial { trial, cleanup } => json!({
            "stage": "tcp_trial",
            "trial_error": trial.to_string(),
            "cleanup": capture_cleanup_artifact(cleanup),
        }),
        PktmonCapturedTrialError::StopConvert(error) => json!({
            "stage": "stop_or_convert",
            "detail": capture_command_error_artifact(error),
        }),
        PktmonCapturedTrialError::Analysis(error) => json!({
            "stage": "offline_analysis",
            "detail": error.to_string(),
        }),
    };
    json!({
        "success": false,
        "mode": mode,
        "error": error.to_string(),
        "detail": detail,
    })
}

fn capture_command_error_artifact(error: &CaptureCommandError) -> serde_json::Value {
    match error {
        CaptureCommandError::Spawn(error) => json!({
            "kind": "spawn",
            "error": error.to_string(),
        }),
        CaptureCommandError::CommandFailed(results) => json!({
            "kind": "command_failed",
            "commands": results,
        }),
    }
}

fn capture_cleanup_artifact(outcome: &CaptureCleanupOutcome) -> serde_json::Value {
    match outcome {
        CaptureCleanupOutcome::Completed { commands } => json!({
            "status": "completed",
            "commands": commands,
        }),
        CaptureCleanupOutcome::Failed { error } => json!({
            "status": "failed",
            "detail": capture_command_error_artifact(error),
        }),
    }
}

async fn run_tcp_length_pairs(
    session: &SessionConfig,
) -> Result<Vec<TcpActivePair<bd_fep::tcp::TcpTrialResult>>> {
    let mut pairs = Vec::new();
    let mutations = [
        (
            "insert",
            Mutation::Insert {
                offset: 400,
                bytes: vec![0xa5, 0x5a, 0x01],
            },
        ),
        (
            "delete",
            Mutation::Delete {
                offset: 400,
                length: 3,
            },
        ),
        ("truncate", Mutation::Truncate { new_len: 600 }),
    ];
    for (index, (name, mutation)) in mutations.into_iter().enumerate() {
        for direction in [bd_fep::Direction::AToB, bd_fep::Direction::BToA] {
            let label = format!("tcp/{name}/{direction:?}");
            let seed = derived_seed(session.deterministic_seed, &label);
            let mut config = session.clone();
            config.deterministic_seed = seed;
            let inputs = section9_inputs();
            let control = run_tcp_trial_with_options(
                config.clone(),
                BidirectionalMitmConfig::default(),
                inputs.clone(),
                TcpTrialOptions::default(),
            )
            .await?;
            let mut mitm = BidirectionalMitmConfig::default();
            let direction_config = DirectionMitmConfig {
                default: EpochMitmPlan::default(),
                epochs: [(
                    2,
                    EpochMitmPlan {
                        mutations: vec![mutation.clone()],
                        delivery: Default::default(),
                    },
                )]
                .into_iter()
                .collect(),
            };
            match direction {
                bd_fep::Direction::AToB => mitm.a_to_b = direction_config,
                bd_fep::Direction::BToA => mitm.b_to_a = direction_config,
            }
            let mutated =
                run_tcp_trial_with_options(config, mitm, inputs, TcpTrialOptions::default())
                    .await?;
            pairs.push(TcpActivePair {
                id: format!("{name}_{direction:?}_{index}").to_lowercase(),
                seed,
                expected_classification:
                    "denial_of_service_or_permanent_non_delivery; never forged DATA/FIN/close"
                        .to_owned(),
                control,
                mutated,
            });
        }
    }
    Ok(pairs)
}

async fn run_timed_batch(
    session: SessionConfig,
    output: &Path,
    epochs: u64,
    repetitions: u32,
) -> Result<TimedBatchSummary> {
    if epochs == 0 || repetitions == 0 {
        bail!("timed epochs and repetitions must be positive");
    }
    fs::create_dir_all(output)?;
    let mut summary = TimedBatchSummary {
        repetitions,
        epochs_per_trial: epochs,
        deadline_misses_a: 0,
        deadline_misses_b: 0,
        skew_violations_a: 0,
        skew_violations_b: 0,
        overruns_a: 0,
        overruns_b: 0,
        oracle_failures: 0,
        interpretation:
            "Implementation/systems behavior only; wall-clock timing is not normative BD-FEP semantics."
                .to_owned(),
    };
    let mut index_file = BufWriter::new(File::create(output.join("index.jsonl"))?);
    for repetition in 0..repetitions {
        let mut config = session.clone();
        config.max_epochs = config.max_epochs.max(epochs);
        config.deterministic_seed =
            derived_seed(session.deterministic_seed, &format!("timed/{repetition}"));
        let mut trial = TimedTrialConfig::new(timed_inputs(epochs));
        let skew_ns = (config.timed_clock_skew_tolerance_ms as i64) * 1_000_000;
        (trial.clock_offset_a_ns, trial.clock_offset_b_ns) =
            timed_clock_offsets(repetition, skew_ns);
        let result = run_timed_trial(config, trial).await?;
        summary.deadline_misses_a += result.summary.deadline_misses_a;
        summary.deadline_misses_b += result.summary.deadline_misses_b;
        summary.skew_violations_a += result.summary.clock_skew_violations_a;
        summary.skew_violations_b += result.summary.clock_skew_violations_b;
        summary.overruns_a += result.summary.overruns_a;
        summary.overruns_b += result.summary.overruns_b;
        if !result.summary.all_oracle_comparisons_passed {
            summary.oracle_failures += 1;
        }
        let file_name = format!("trial_{repetition:03}.json");
        write_pretty(output.join(&file_name), &result)?;
        serde_json::to_writer(
            &mut index_file,
            &json!({
                "repetition": repetition,
                "file": file_name,
                "summary": result.summary,
            }),
        )?;
        index_file.write_all(b"\n")?;
    }
    index_file.flush()?;
    write_pretty(output.join("summary.json"), &summary)?;
    Ok(summary)
}

fn timed_clock_offsets(repetition: u32, tolerance_ns: i64) -> (i64, i64) {
    match repetition % 4 {
        0 => (0, 0),
        1 => (tolerance_ns / 2, 0),
        2 => (0, tolerance_ns.saturating_add(1_000_000)),
        _ => (tolerance_ns.saturating_add(1_000_000).saturating_neg(), 0),
    }
}

fn section9_inputs() -> Vec<EpochInput> {
    (0_u8..10)
        .map(|index| {
            EpochInput::new(
                ApplicationInput::Data(vec![index.saturating_add(1); 600]),
                ApplicationInput::Data(vec![0x81_u8.saturating_add(index); 500]),
            )
        })
        .collect()
}

fn close_inputs() -> Vec<EpochInput> {
    let mut inputs = vec![
        EpochInput::new(
            ApplicationInput::Data(vec![0x41; 600]),
            ApplicationInput::Data(vec![0x42; 500]),
        ),
        EpochInput::new(
            ApplicationInput::CloseRequest,
            ApplicationInput::CloseRequest,
        ),
    ];
    inputs.extend((0..6).map(|_| EpochInput::idle()));
    inputs
}

fn timed_inputs(epochs: u64) -> Vec<EpochInput> {
    (0..epochs)
        .map(|epoch| {
            if epoch + 4 == epochs && epochs >= 4 {
                EpochInput::new(
                    ApplicationInput::CloseRequest,
                    ApplicationInput::CloseRequest,
                )
            } else if epoch % 2 == 0 {
                EpochInput::new(
                    ApplicationInput::Data(vec![0x41; 600]),
                    ApplicationInput::Data(vec![0x42; 500]),
                )
            } else {
                EpochInput::idle()
            }
        })
        .collect()
}

fn derived_seed(base: u64, label: &str) -> u64 {
    let mut hash = Sha256::new();
    hash.update(b"BD-FEP CLI trial seed");
    hash.update(base.to_be_bytes());
    hash.update(label.as_bytes());
    let digest: [u8; 32] = hash.finalize().into();
    u64::from_be_bytes(digest[..8].try_into().expect("eight-byte prefix"))
}

fn write_harness_manifest(
    output: &Path,
    harness: &str,
    session: &SessionConfig,
    details: serde_json::Value,
) -> Result<()> {
    let created_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let rustc = std::process::Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .filter(|result| result.status.success())
        .map(|result| String::from_utf8_lossy(&result.stdout).trim().to_owned());
    let source_hash = executable_source_tree_sha256(Path::new(env!("CARGO_MANIFEST_DIR")))?;
    let artifact_sha256 = harness_artifact_hashes(output)?;
    write_pretty(
        output.join("manifest.json"),
        &json!({
            "run_manifest_schema_version": 1,
            "harness": harness,
            "created_unix_ms": created_unix_ms,
            "package_version": env!("CARGO_PKG_VERSION"),
            "rustc": rustc,
            "session": session,
            "details": details,
            "executable_source_tree_sha256": source_hash,
            "executable_source_tree_sha256_scope": EXECUTABLE_SOURCE_HASH_SCOPE,
            "artifact_sha256": artifact_sha256,
            "artifact_hash_scope": "Every regular file recursively below this directory except manifest.json.",
        }),
    )
}

fn harness_artifact_hashes(output: &Path) -> Result<BTreeMap<String, String>> {
    let mut files = Vec::new();
    collect_artifact_files(output, &mut files)?;
    files.sort();
    let mut hashes = BTreeMap::new();
    for path in files {
        let relative = path
            .strip_prefix(output)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if relative == "manifest.json" {
            continue;
        }
        let mut reader =
            BufReader::new(File::open(&path).with_context(|| {
                format!("could not open artifact for hashing: {}", path.display())
            })?);
        let mut hash = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let read = reader.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hash.update(&buffer[..read]);
        }
        hashes.insert(relative, hex::encode(hash.finalize()));
    }
    Ok(hashes)
}

fn collect_artifact_files(directory: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_artifact_files(&path, files)?;
        } else if path.is_file() {
            files.push(path);
        }
    }
    Ok(())
}

fn write_pretty(path: impl AsRef<Path>, value: &impl Serialize) -> Result<()> {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let writer = BufWriter::new(
        File::create(path).with_context(|| format!("could not create {}", path.display()))?,
    );
    serde_json::to_writer_pretty(writer, value)
        .with_context(|| format!("could not serialize {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::timed_clock_offsets;

    #[test]
    fn timed_clock_matrix_exercises_both_sides_of_the_skew_tolerance() {
        let tolerance_ns = 2_000_000;
        assert_eq!(timed_clock_offsets(0, tolerance_ns), (0, 0));
        assert_eq!(timed_clock_offsets(1, tolerance_ns), (1_000_000, 0));
        assert_eq!(timed_clock_offsets(2, tolerance_ns), (0, 3_000_000));
        assert_eq!(timed_clock_offsets(3, tolerance_ns), (-3_000_000, 0));
    }
}
